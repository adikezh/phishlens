# PhishLens — evidence-backed delivery status

This file separates the runnable Community release from Business integrations
that require external accounts, providers, or deployment-specific decisions.

## Confirmed in this checkout

- Go build succeeds with Go 1.26.11 on Windows amd64.
- `go test ./...` passes.
- Regression fixtures: 3 demos plus 200 numbered copies of two synthetic messages,
  all verdicts pinned (macro-F1 1.00 here is not a quality measure).
- Realistic corpus: 202 hand-written scenarios (ru/en/kz) with an attacks-found /
  false-alarms gate in CI, as TZ §10 requires in size.
- Real mail, rules only: 57% of 1036 real phishing letters found, 1.3% false alarms on
  2820 real ordinary letters. Method and limits: `docs/corpus-provenance.md`.
- CLI text/EML analysis works without an LLM and keeps reputation failures as
  explicit degradation warnings.
- The HTTP service exposes `/health`, `/metrics`, `/v1/analyze`, analysis
  retrieval, API-key authentication, SQLite persistence, allow/block lists,
  brands, statistics, and analyst review status.
- Confirmed phishing IOCs are retained without message bodies and export as
  STIX 2.1 or MISP JSON through `phishlens ioc export`.
- Configured Wazuh HTTP delivery sends thresholded, privacy-safe verdict events
  with Basic Auth; unavailable Wazuh is reported as a degraded notification.
- Admin API manages org-scoped HMAC webhook subscriptions; secrets are
  encrypted at rest and managed subscriptions are delivered on verdicts.
- `phishlens report` now emits Markdown, minimal valid DOCX, and PDF formats
  from privacy-safe aggregate statistics.
- Helm chart renders and lints with PVC-backed SQLite, probes, resource limits,
  non-root/read-only security controls, and optional existingSecret/Ingress.
- Direct HTTPS is supported by `server.tls.cert` + `server.tls.key`, with
  configuration validation preventing one-sided TLS settings.
- Business licensing now requires an Ed25519 signature, configured public key,
  valid edition/org claims, and an optional non-expired `expires_at` claim.
- Analyst API actions now support campaign grouping, blocklisting a domain from
  a submission, local incident escalation with audit records, and bounded
  organization-scoped bulk review actions.
- `phishlens weights tune` now calibrates bounded signal weights from analyst
  JSONL labels and writes a reproducible YAML override file.
- L-07 tracking pixels and missing unsubscribe instructions are detected from
  inline-image metadata/HTML and marketing-language context.
- L-08 QR codes in image submissions are decoded locally; only HTTP(S) QR
  payloads are added to the normal link-analysis path.
- L-03 known shorteners are expanded with bounded HEAD redirects and private/
  local-address rejection; expansion is disabled in offline mode.
- H-05 Received IPs can be checked through the existing TI reputation contract;
  H-07 detects known bulk-mailer headers on single-recipient messages.
- C-06 recognizes valid 12-digit Kazakhstan IIN/BIN checksums as additional
  finance-request evidence.
- A-02 lists ZIP, RAR4, RAR5, and 7z entries without extracting files; encrypted
  archives remain explicit signals and archive executable names are inspected.
  RAR5 parsing is metadata-only, bounded, and covered by a synthetic regression
  test; malformed or encrypted headers remain conservative.
- A-03 detects VBA directory markers in legacy OLE Office attachments without
  opening or executing macro streams.
- C-04 compares detected message language with the configured brand locale;
  unknown language and machine-translation claims remain out of scope.
- TheHive 5 notifier posts privacy-safe alerts with domains and attachment
  hashes, bearer authentication, organisation routing, verdict thresholding,
  bounded timeouts, and non-secret error handling. A live TheHive account is
  still required for external verification.
- DFIR-IRIS v2 and Jira REST notifiers create privacy-safe cases/issues with
  verdict thresholds; destination accounts and permissions remain external
  verification gates.
- OIDC login/callback/logout now verify provider discovery, authorization state,
  ID-token audience and nonce, and issue signed HttpOnly sessions with default-
  deny role mapping. A live IdP, group/tenant claim mapping, rotation and
  multi-instance session test remain deployment gates.
- REST analysis now reserves an ID, returns the completed result within the
  10-second synchronous budget, or returns `202 Accepted` with `Location` and
  `Retry-After` while the same persisted resource is processed.
- Telegram receiver now implements bounded Bot API long polling, `/start
  <org-code>` binding, text/photo intake, a 10 MiB photo limit, and verdict
  replies through the shared analyzer. A live bot token and organization
  binding procedure remain external verification gates.
- Outlook add-in now reads Office MIME slices correctly, supports SSO cookie or
  operator-entered API key without shipping a credential, polls `202` results,
  and declares a VersionOverrides ribbon command. Sideloading in a real M365
  tenant and HTTPS/manifest validation remain external gates.
- IMAP receiver now polls IMAPS for unseen messages with a 25 MiB bound, sends
  `.eml` through the shared analyzer, marks only successful messages as seen,
  optionally moves them to `processed_folder`, and supports an explicit
  privacy-safe SMTP verdict reply.
- Microsoft Graph receiver now uses client-credentials OAuth, mailbox delta
  polling, bounded MIME `$value` downloads, shared analysis, `isRead` updates,
  and a private persisted delta cursor. Live Azure app permissions and tenant
  validation remain external gates.
- `ocr.mode=vision_llm` now routes images to Ollama or OpenAI-compatible vision
  providers for untrusted transcription, then runs normal URL extraction and
  deterministic scoring. A live model/container and multilingual OCR quality
  corpus remain external evidence gates.
- Image and inline-image parsing now computes perceptual hashes from decoded
  pixels, brand matching consumes configured `logo_phash`, and external OCR
  receives a re-encoded PNG without source EXIF metadata. Image palette matching
  is implemented; curated logo hashes and colour palettes remain data/product
  quality gates.
- A local `deploy/ocr` Tesseract adapter is now implemented and tested with
  Russian, English, and Kazakh language packs. The Compose profile, health
  endpoint, bounded image input, timeout, and degraded-main-service behavior
  are covered; multilingual OCR quality still needs a representative corpus.
- Custom organization brands now persist `colors` and `logo_phash` through
  migration 0005, and legacy Windows-1251/Koi8-compatible MIME text is decoded
  before language and signal analysis.
- Community storage defaults to metadata/signals only; message bodies require
  explicit `storage.store_bodies=true` and an encryption key for encrypted
  storage.
- PostgreSQL storage is implemented through pgx with the same Store contract;
  hosted CI runs migrations and CRUD/statistics integration tests against a
  disposable PostgreSQL service.
- The TЗ offline performance gate is executable: 50 simultaneous text analyses
  at `GOMAXPROCS=2`, with p95 ≤300 ms and no network/LLM/storage writes; see
  `docs/performance.md`. Full-provider p95 and capacity remain deployment gates.
- Local `govulncheck ./...` reports no vulnerabilities in reachable code paths;
  one unrelated vulnerability remains in a required-but-unreachable module.
- Reputation HTTP/DNS/RDAP providers now have per-provider circuit breakers
  (three failures, 30-second cooldown) and a privacy-safe persistent cache with
  TTL across application restarts.
- H-04 own authentication fallback is implemented for raw EML without
  `Authentication-Results`: SPF on the first external `Received` IP, DKIM DNS
  verification, and DMARC policy/alignment. DNS outages remain unknown and are
  reported as degraded analysis warnings.
- The deterministic registry now contains 60 separately registered checks,
  including specialized SMS/card, invoice-fraud, cloud-form, data-URI, and
  Received-route evidence; each new check has a localized explanation and test.
- `phishlens report --format awareness` now exports HTML training cards from
  confirmed phishing cases using only verdict, score, brand, signal IDs, and
  generic lessons; message subjects, bodies, addresses, and submission IDs are
  excluded.
- `phishlens backup --out ...` creates a validated SQLite snapshot via
  `VACUUM INTO`; `phishlens restore --in ... --force` validates integrity before
  atomic replacement. PostgreSQL backup remains a DBA/platform responsibility.
- `GET /v1/privacy/export?subject=...` provides an org-scoped, audited subject
  export; Community exports metadata only, while explicitly enabled Business
  storage can return the decrypted message to an authorized admin.
- LLM `calls_per_hour` and `usd_per_day` budgets are enforced in-process;
  provider-specific USD-per-1K input/output prices are configured explicitly,
  while zero-priced local providers are counted only against the call cap.
- Outlook add-in now ships the referenced 64x64 and 128x128 PNG assets; Gmail
  Apps Script manifest has a real HTTPS logo URL, and CI validates both static
  manifests plus required assets.

## Community v1 gates still to close

- [x] Add reproducible regression fixtures with pinned verdicts.
- [x] Add a realistic corpus of 200+ distinct scenarios with a holdout part.
- [x] Measure on real public mail with provenance (`scripts/real_corpus.py`).
- [x] Decide the case "LLM says phishing, rules are silent": `needs_review`.
- [ ] Raise detection of lures without a brand or technical trace with a stronger model.
- [ ] Real-world accuracy for Kazakhstan: public corpora are English and old, so this
  needs the pilot. Raw external messages stay out of the repository.
- [x] Add a reproducible pilot FP/FN report and weight-calibration runbook;
  real submissions, analyst approval, and the two-week pilot remain external.
- [x] Black-box API/UI E2E script against a started server covers persistence,
  retrieval, user-vs-admin queue RBAC, deletion, and browser-visible admin key
  loading. Verified locally on 2026-09-23 with `python scripts/ui_smoke.py
  http://127.0.0.1:18083 --admin-key <admin> --user-key <user>` against a
  real `phishlens serve` process. With `--max-upload-mb 1`, the same script
  also verifies an oversized multipart request returns HTTP 413.
- [x] Add deterministic local weight tuning from analyst labels; pilot owners
  still must review and approve any tuned weights before deployment.
- [x] Add fuzz tests for text/EML dispatch, HTML/URL extraction, and attachment listing paths.
- [x] Docker Compose runtime smoke: init volume ownership, non-root image,
  read-only rootfs, no-new-privileges, and `/health` verified locally.
- [x] CI container runtime smoke: named-volume ownership, read-only rootfs,
  dropped capabilities, health endpoint, and add-in assets.
- [x] CI container smoke exercises all three built-in API demos and enforces
  a five-second end-to-end response gate.
- [x] Community PDF static analysis: bounded URL/text extraction and active
  feature detection without rendering or executing PDF actions. Local Tesseract
  OCR is available as an optional OCR/Business extension; multilingual quality
  remains an external gate.
- [x] Add a reproducible local landing/demo artifact: browser-captured GIF,
  architecture scheme, and an explicitly qualified comparison table.

## Business / external gates (not locally provable)

- Gmail add-in host validation and live IMAP/Graph/Outlook/M365
  provider/host validation, plus Telegram bot/token verification.
- Configure and verify a real URLhaus Auth-Key; without it the provider is explicitly degraded to unknown.
- Safe Browsing, AbuseIPDB, and VirusTotal integrations are implemented with bounded HTTP clients and fail-closed-to-unknown behavior; live account/key/rate-limit verification remains external.
- Live OIDC IdP/group/tenant verification, multi-tenant production isolation,
  live TheHive/IRIS/Jira account verification.
- Sandbox client, SSRF checks, L-05 login-form signal, and Chrome image entrypoint are implemented; isolated deployment, egress proxy policy, and live browser smoke evidence remain external.
- Pilot evidence: one organization, two weeks, at least 20 real submissions,
  measured false positives/negatives, and owner-approved weight changes.
- Public HTTPS demo remains open. Registry publication is closed for the
  current Community release: `ghcr.io/adikezh/phishlens:v0.2.5` is published
  and its `/health` endpoint was verified from the pulled image.
- Periodic reports now persist department and review timestamps and include
  department breakdowns plus average review time; reaction-time interpretation
  still needs validation against a real pilot workflow.

## Required release evidence

Every release must record the exact commit, Go version, test commands and
results, dependency/security scan output, container digest, configuration
defaults, and the external gates that remain unverified. A green local test is
not evidence for hosted-provider behavior or production readiness. The
`v0.2.2`, `v0.2.3`, `v0.2.4`, and `v0.2.5` records are maintained in
[`docs/releases/v0.2.2.md`](docs/releases/v0.2.2.md) and
[`docs/releases/v0.2.3.md`](docs/releases/v0.2.3.md) and
[`docs/releases/v0.2.4.md`](docs/releases/v0.2.4.md) and
[`docs/releases/v0.2.5.md`](docs/releases/v0.2.5.md).
