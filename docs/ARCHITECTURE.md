# ZeroBunker — architecture and API contract (v2: storage-provider marketplace)

Zero-knowledge cold storage on LTO tape. ZeroBunker is a platform: independent **storage
providers** register, are approved by a platform admin, set their own prices, bring their own
S3-compatible staging storage and their own payment accounts, and write the tapes. A customer picks
1–3 providers for a vault; **each provider keeps one full copy**. The customer encrypts files on
their own computer, uploads the same ciphertext to every chosen provider's staging bucket, seals
the vault, and each provider writes its copy to tape. **The platform never handles money**: every
payment goes straight to a provider (card through the provider's own Stripe key, Bitcoin to the
provider's own wallet). There is no platform fee and no recurring storage fee.

This file is the single binding contract between `server/` and `desktop/` (customer, provider and
platform-admin modes of one desktop app). If something here is wrong or missing, change this file
in the same change as the code. (It absorbed `V2-PROVIDERS.md`, which now only points here.)

## Decisions (confirmed by the owner)

| Topic | Decision |
|---|---|
| Encryption | Client-side only, with `age`. Server and providers never see plaintext, file names or keys. |
| Providers | Independent, approved by a platform admin, own prices, own S3 staging bucket, own Stripe key / Bitcoin wallet, write the tapes. One provider record per user account. |
| Copies | `copies` = the providers chosen (1–3), one full copy each. No in-provider redundancy. |
| Payment timing | Everything at vault creation, one payment per chosen provider (staging rent + archive fee on the rented size, at that provider's prices). Sealing is free. Restore is paid to the provider restored from. |
| Payment methods | Card (Stripe Checkout with the provider's restricted key) and Bitcoin (to the provider's xpub or address). A provider needs at least one. `mock` implementations in dev. |
| Provider secrets | Stored on the platform, AES-256-GCM encrypted at rest, write-only through the API. |
| Monthly verification | A provider asserts its tapes monthly (or declares lost copies); overdue -> delisted until it verifies. |
| Public provider history | First vault, total sealed, verifications done/expected, data-loss incidents with a public report; computed by the server. |
| Archive code | Secret. Restore needs the owner's session AND the code. Server stores only a hash + a 4-char hint. |
| Platform admin | Inside the desktop app for `role = admin`: approve/reject/suspend providers, users, audit log, stats. Cannot read secrets, move money or operate providers' jobs. |
| Customer "verify copies" screen, AI model catalog, deposit certificate | Not in this version. |
| Transfer to another user | Yes. |
| Themes / languages | Light + dark; Romanian (default) + English. |

## Repository layout

```
server/   (this repository) Go module at the root: cmd/zerobunkerd (API + jobs + CLI), internal/...,
          e2e/ (integration tests), api/openapi.yaml, deploy/ (docker-compose.yml: postgres, minio,
          mailpit; .env.example), docs/ (this file)
desktop/  npm workspace: the Tauri 2 + React + TS desktop app (customer, provider and admin modes)
site/     static marketing website (standalone npm package)
```

## Backend stack

Go 1.27, `chi`, `pgx/v5`, SQL migrations embedded (goose; v2 is a squashed baseline `00001_v2_baseline.sql`),
`aws-sdk-go-v2` S3, `stripe-go`, argon2id passwords, JWT access (15 min) + opaque refresh tokens (30 d,
rotated, hashed in DB). Config by env only (`deploy/.env.example`). Ports in dev: API 8080, Postgres
54329, MinIO 9000/9001, Mailpit 1025/8025.

Internal packages: `secrets` (redacting `Secret` type + AES-GCM box), `netguard` (SSRF rules),
`storage` (S3 client per provider + storage check), `payments` (card gateways `stripe` | `mock`,
Bitcoin rate source `http` | `mock`, chain `esplora` | `mock`), `btc` (BIP32 public derivation,
xpub/ypub/zpub/tpub/upub/vpub, P2PKH / P2SH-P2WPKH / P2WPKH addresses, address validation, verified
against BIP32/49/84/173/350 vectors), `pricing`, `state` (lifecycles as pure functions), `mailer`.

All money is integer euro cents; Bitcoin amounts are integer satoshi. All sizes are bytes
(1 TB = 10^12 bytes, 1 GB = 10^9). For one copy at one provider (rates snapshotted on the copy):
`staging = ceil(quota_bytes * staging_rate_cents_per_tb_day * period_days / 1e12)`,
`archive = ceil(quota_bytes * archive_rate_cents_per_tb / 1e12)`, payment `max(50, staging + archive)`
(the minimum applies to the total). The archive fee is on the rented size; unused space is not refunded.
Extension: per copy `max(50, ceil(quota_bytes * staging_rate * days / 1e12))`. Restore:
`max(50, ceil(archive_bytes * restore_rate(speed) / 1e12))` at the copy's snapshotted rate.
Bitcoin: `sats = ceil(amount_cents * 1e8 / rate_cents_per_btc)` (rounded UP; `rate` = euro cents per BTC).

## Crypto model (client, in Rust)

- At vault creation the client decides the **recipient** (an age X25519 public key):
  - `key_mode = "passphrase"`: the app generates a fresh X25519 identity, encrypts the
    identity with the user's passphrase (age scrypt), and sends that blob as `wrapped_identity`.
    The server stores it opaquely so any device can restore with just the passphrase.
  - `key_mode = "age"`: the user supplies (or generates and saves to a file) their own age key.
    Only the public key is sent. `wrapped_identity` is null.
- Every file is encrypted as a streaming age file to the recipient and uploaded as one S3
  object with an opaque id. Paths, names, sizes and mtimes live only in the **manifest**:
  a JSON document, age-encrypted, uploaded as an object of kind `manifest`.
- The manifest is kept by the server forever (small, hot storage) so the owner can browse a
  sealed vault's contents without a restore. Data objects leave S3 once on tape.
- Each object's SHA-256 (of ciphertext) is computed by the client, sent at `complete`, and
  is what the operator verifies before and after tape.
- `wrapped_identity` format: an ASCII-armored age file encrypted with the passphrase (scrypt)
  whose plaintext is the single `AGE-SECRET-KEY-1…` line.
- Manifest plaintext (before age encryption to the vault recipient):
  `{"version":1,"vault_id":"…","files":[{"object_id","path","name","size","mtime","sha256","ciphertext_size"}]}`
  where `path` is "/"-separated and relative, `mtime` is Unix seconds, `sha256` is the hex
  SHA-256 of the ciphertext object. Readers must reject absolute paths and `..` segments.
- Recipients are X25519 (`age1…`) in v1. Post-quantum `age1pq…` recipients are a later option.

## Roles and providers

`users.role`: `user` | `admin` (platform admin). Being a provider is not a role: it is a `provider`
record owned by a user (one per user). A provider account can also be a customer of other providers.
Platform admins cannot own a provider.

```
provider = {id, owner_user_id, status, review_note, public_name, country (ISO 3166-1 alpha-2, upper case),
  languages [BCP-47], description (<= 500), contact_email, contact_phone,
  pricing: {currency:"EUR", staging_rate_cents_per_tb_day|null, archive_rate_cents_per_tb|null,
            restore_rates_cents_per_tb:{h24?,d7?,d30?} /* enabled tiers only, >= 1 */, restore_download_days (1..90)},
  storage: {configured, endpoint, region, bucket, force_path_style, access_key_hint, last_check:{ok,at,error}|null},
  payments: {stripe:{configured, key_hint, last_check}, bitcoin:{configured, kind:"xpub"|"address"|null, hint, network}},
  verification: {last_verified_at, next_due_at, overdue},
  history: {first_vault_at, sealed_bytes_total, verifications_done, verifications_expected,
            incidents:[{id, occurred_at, summary, report_url_or_text, vault_copies_affected, admin_note, annotated_at}]},
  missing_for_submit: ["profile"|"pricing"|"storage"|"payments"],
  created_at, submitted_at, approved_at}
provider_public = {id, public_name, country, languages, description, contact_email, contact_phone, pricing,
  payment_methods:["card"?,"bitcoin"?], history, listed, approved_at}
admin_provider = provider + {owner_email, deleted_at}
```
Hints are `"…" + last 4 characters` (just `"…"` for values under 8 characters). The public view never
carries storage, secrets, owner identity or review notes. Rates: 1..10 000 000 cents.

Status (`draft|pending|approved|rejected|suspended|delisted`):
- `draft` (and `rejected`): edits freely; `POST /provider/submit` requires profile complete (name, country,
  >= 1 language, contact email or phone), valid pricing, storage check passed, at least one payment
  method configured (Stripe key checked, or Bitcoin) -> `pending` (422 `provider_incomplete` otherwise).
- Platform admin: `pending -> approved | rejected(note)`; `approved|delisted -> suspended(note)`;
  `suspended -> approved` (reinstate). The owner is emailed (kinds `provider_approved|rejected|suspended`).
- `delisted` is automatic when the monthly verification is overdue; verifying returns it to `approved`.
- Only `approved` providers are listed and can receive new vaults. Existing copies, jobs and restores
  continue in every status, except that a `suspended` provider takes no payments (409 `provider_suspended`).
- Renaming or changing the country of an `approved`/`delisted` provider sends it back to `pending`.
  Price changes apply to new vaults only: every copy snapshots the rates it was sold at.
- Removing the last payment method of a submitted provider -> 409 `last_payment_method`.

### Secrets
Storage access key + secret key, the Stripe restricted key and the Bitcoin xpub/address are sealed with
AES-256-GCM under `SECRETS_KEY` (32 bytes hex, separate from `ARCHIVE_CODE_KEY`). Each ciphertext
starts with the id of the key that sealed it (`SECRETS_KEY_ID`); retired keys in `SECRETS_OLD_KEYS`
still decrypt, so the master key can be rotated. The AAD binds each ciphertext to its provider and field.
In memory they are `secrets.Secret`, whose `String`, `GoString`, `Format`, `MarshalJSON`, `MarshalText`
and `LogValue` all print `[REDACTED]`; only `Reveal()` (at the SDK call) gives the plaintext. They are
write-only through the API, never logged, never in audit details or error messages, never returned
to anyone (admins included).

### Provider storage endpoint (SSRF)
The server calls the endpoint the provider typed. It must be `https://host[:port]` (no credentials,
path or query); plain http and private addresses only in `APP_ENV=dev` (`ALLOW_PRIVATE_ENDPOINTS`).
The host is resolved and refused if any address is loopback, private, link-local (incl. metadata
169.254.169.254), CGNAT (incl. 100.100.100.200), unique-local (incl. fd00:ec2::254), multicast,
reserved, NAT64/6to4 or documentation ranges. The same check runs again in the dialer's `Control`
function on the actual socket address (DNS rebinding cannot slip past), no proxy, redirects are never
followed, timeouts 10 s connect / 10 s TLS / 60 s response header. The storage check does a
put/get/delete of a probe object and a multipart round trip; settings are stored only if it passes.
Each provider gets its own S3 client built from its decrypted credentials, cached per
`storage_version` (bumped on every change, so a stale client is never reused). Presigned URLs are
signed for the provider's endpoint.

### Card payments with the provider's Stripe key
The provider pastes a Stripe **restricted** key (`rk_live_`/`rk_test_`; minimum permissions: Checkout
Sessions write + read). Saving it lists one checkout session (a harmless read) to check it. The server
creates Checkout Sessions with that key (`client_reference_id` = payment id; metadata: payment, vault
and copy ids, purpose; description generic: purpose + internal ids, never the vault name). No webhooks:
confirmation is by retrieving the session — when the customer's app polls `GET /payments/{id}`
(throttled per payment, `PAYMENT_POLL_INTERVAL`) and from the background job (pending, and expired
within 2 h) — through the same idempotent confirm path; amount, currency and session ownership must match.

### Bitcoin
- Config: an account-level extended public key (xpub/ypub/zpub on mainnet, tpub/upub/vpub on testnet;
  P2PKH / P2SH-P2WPKH / P2WPKH; receive chain 0, a fresh address per quote by index; the server stores
  the next index; re-saving the same key keeps the index, a new key starts at 0) — recommended — or a
  single address (then one open Bitcoin payment per provider at a time: 409 `bitcoin_address_busy`).
  Private keys and keys/addresses of the other network (`BTC_NETWORK`) are refused (`wrong_network`).
- Quote: rate from `BTC_RATE_URL` (`mock` in dev), satoshi rounded up, valid `BTC_QUOTE_MINUTES` (30);
  rate, sats, address and expiry are stored. A payment can be re-quoted; older quotes are `superseded`
  and still watched.
- Detection: `ESPLORA_URL` (Esplora API; `mock` in dev) watched by the job and on customer polls.
  Seen -> `confirming`; `BTC_CONFIRMATIONS` (2) -> `paid`. Less than the quote, first seen after the
  quote expired, or paid to a superseded quote never auto-confirms: `needs_review` with
  `review_reason: underpaid|late|superseded_quote`; the provider accepts (-> `paid`) or rejects
  (-> `failed`), audited. Expired quotes are watched for `BTC_LATE_WATCH` (7 d). Money arriving for a
  payment already paid is logged and audited (`payment.bitcoin_duplicate`) for the provider to refund;
  it never credits twice.

## Lifecycles

Vault `status`: `pending_payment -> open -> sealed -> archived`, plus `expired` (staging lapsed, data
deleted after 48 h grace) and `deleted` (owner deleted before seal, abandoned unpaid, or the owner
deleted the account).
- `pending_payment`: waiting until **every** copy that is not cancelled is paid; then `open`, every copy
  `open`, `staging_expires_at = paid_at + period_days`. A vault not fully paid 24 h after creation
  (and with no payment `confirming`/`needs_review`) is abandoned: `deleted`. Paid copies of an
  abandoned or deleted vault are not refunded automatically (the provider's matter; logged).
- `sealed`: `POST /seal` (free); immutable; one archive job per copy.
- `archived`: every copy that is neither `lost` nor `cancelled` is archived (and at least one is).

Vault copy `status`: `pending_payment -> open -> sealed -> archived`, `pending_payment -> cancelled`
(dropped), `sealed|archived -> lost` (declared at verification).

Payment `status`: `pending -> confirming -> paid`; `pending -> paid` (card); `pending|confirming ->
needs_review -> paid|failed`; `pending -> expired|failed`; a retry moves `expired|failed -> pending`;
late confirmations of `expired|failed` card payments are honoured; `paid` is terminal.

Restore: `pending_payment -> queued -> in_progress -> ready -> expired`, plus `failed` and `cancelled`
(`cancel_reason: account_deleted`). Archive job: `queued -> claimed -> done | failed` (failed can be
claimed again) and `cancelled` (`account_deleted` | `copy_lost`). `due_at = paid_at + {24 h|7 d|30 d}`.
When ready, objects sit in the restoring provider's bucket for that copy's `restore_download_days`.

Archive code: `ZB-XXXX-XXXX-XXXX-XXXX`, Crockford base32, 80 random bits, generated in the seal
transaction. Stored as SHA-256 hash + hint (`ZB-XXXX`). The plaintext is kept encrypted with a server
key only until the client acknowledges it was saved, then erased.

## API contract

Base `/v1`. JSON. Auth `Authorization: Bearer <access>`. Timestamps RFC 3339 UTC. IDs are UUIDs.
Errors: HTTP status + `{"error":{"code":"snake_case","message":"..."}}`.
Lists: `{"items":[...],"next_cursor":null|"..."}` with `?cursor=&limit=` (limit default 50, max 200;
pass `next_cursor` back as `cursor`). Every list endpoint below is paginated this way.
The backend also publishes `api/openapi.yaml` generated/written from this section.

### Auth and account
```
POST /auth/register            {email,password,name,locale,account_type?,provider?} -> 201 {user,access_token,refresh_token,expires_in}
POST /auth/login               {email,password}             -> same shape
POST /auth/refresh             {refresh_token}              -> same shape
POST /auth/logout              {refresh_token}              -> 204
POST /auth/verify-email        {token}                      -> 204   (Bearer required)
POST /auth/resend-verification                              -> 204   (Bearer required)
POST /auth/password/forgot     {email}                      -> 204 (always)
POST /auth/password/reset      {email,token,password}       -> 204   (revokes all refresh tokens)
GET  /me -> user   PATCH /me {name?,locale?} -> user   POST /me/password {current_password,new_password} -> 204
GET  /me/deletion-preview      -> deletion_preview
POST /me/delete                {password}                   -> 204   (see "Account deletion")
```
`user = {id,email,name,locale,role:"user"|"admin",email_verified,provider:{id,status}|null,created_at}`
(`provider` = the provider the account owns, if any: the desktop app switches to provider mode).
Register also takes `account_type: "customer"|"provider"` (default customer) and/or
`provider: {public_name?, country?}`; either creates the account plus a `draft` provider (the UI's
"client" / "furnizor" choice). A customer can become a provider later with `POST /provider`.
Creating a vault requires a verified email. Email links use a 6-digit code typed in the app
(no deep links in v1); `token` is that code. A code allows 5 wrong attempts; verify codes live
24 h, reset codes 1 h. `email` is required on reset because a 6-digit code alone is not unique.
`expires_in` is the access-token lifetime in seconds (900). Refresh tokens rotate on every
`/auth/refresh`; replaying a used refresh token revokes that whole session family.
Passwords: 8-256 chars. `locale`: `ro` (default) | `en`. Login of a disabled account -> 403 `account_disabled`.

### Account deletion
`POST /me/delete {password}` -> 204 (rate limited like login; wrong password 422 `invalid_credentials`;
platform admins 403 `admin_not_deletable`; the owner of a provider that still hosts copies in
`open|sealed|archived` -> 409 `provider_has_copies` — a platform admin winds the provider down first).
`GET /me/deletion-preview -> {deletable, provider_has_copies, reason: null|"admin_account"|"provider_has_copies",
vaults, archived_vaults, sealed_vaults, staging_vaults, unpaid_vaults, restores_in_progress, restores_ready,
pending_payments, transfers_outgoing, transfers_incoming}`.
In one transaction (user row locked): refresh tokens and email codes deleted; the user anonymised
(`deleted+<id>@deleted.invalid`, name and password hash cleared, `deleted_at`); an owned provider without
hosted copies is retired (`deleted_at`, secrets wiped, hidden everywhere); pending payments expired
(card checkouts closed after commit, all payments kept); pending extensions cancelled; every vault
`deleted` with name, recipient, wrapped identity and archive code cleared; tape copies at every provider
marked `orphaned_at`; unfinished archive jobs and restores `cancelled` (`account_deleted`); pending
transfers cancelled. Audit `account.self_delete` (no IP, no address). After commit the confirmation
mail (kind `account_deleted`) goes to the original address, then every copy's staging objects,
manifests and open uploads are purged from **each provider's bucket with that provider's credentials**,
and restore downloads from the restoring provider's bucket (retried by the background job). No refunds.

### Platform and public provider list (no auth, CORS-readable)
```
GET /platform        -> {size_tiers_gb, period_days, max_providers_per_vault, bitcoin_enabled, network:"mainnet"|"testnet",
                         currency:"EUR", min_charge_cents:50, bitcoin_confirmations, bitcoin_quote_minutes}
GET /providers       ?sort=name|country|price|staging_rate|archive_rate &order=asc|desc &country=RO
                     -> {items:[provider_public], next_cursor:null}   (approved only, all at once, max 200)
GET /providers/{id}  -> provider_public   (any provider ever approved; `listed` = approved now; 404 otherwise)
```
`price` sort = `archive_rate + 30 * staging_rate` (1 TB kept 30 days). `size_tiers_gb`/`period_days` are
UI suggestions; `max_providers_per_vault` (1..3) is enforced.

### Vaults
```
POST   /vaults        {name,quota_gb,period_days,key_mode,recipient,wrapped_identity?,provider_ids:[1..max]}
                      -> 201 {vault, payments:[payment]}       (one copy + one payment per provider)
GET    /vaults        -> list of vault          GET /vaults/{id} -> vault          PATCH /vaults/{id} {name} -> vault
DELETE /vaults/{id}   -> 204 (pending_payment|open|expired; purges every copy's staging; pending payments expired; no refund)
DELETE /vaults/{id}/copies/{copy_id} -> vault   (drop an unpaid copy of a pending vault; opens it if the rest is paid)
POST   /vaults/{id}/extend {days} -> {extension, payments:[payment]}   (open, or expired in grace)
```
Validation: `name` 1-100 chars; `quota_gb` 1-1 000 000; `period_days` 1-365; `days` 1-365; `recipient`
`age1` + 58 bech32 chars; `wrapped_identity` required (<= 64 KiB) for `passphrase`, null for `age`;
`provider_ids` distinct, 1..`max_providers_per_vault` (422 `validation_failed`), each approved with a
valid price list and a payment method (422 `provider_unavailable`).
```
vault = {id,name,status,key_mode,recipient,wrapped_identity,quota_bytes,used_bytes,object_count,period_days,
  staging_expires_at,expired_at,purge_at,total_price_cents,archive_bytes,sealed_at,archived_at,archive_code_hint,
  archive_code_acknowledged,active_restore_id,pending_extension:extension|null,copies:[vault_copy],created_at}
vault_copy = {id, provider:{id,public_name,country}, status, price:{staging_cents,archive_cents,total_cents},
  rates:{currency,staging_rate_cents_per_tb_day,archive_rate_cents_per_tb,restore_rates_cents_per_tb,restore_download_days},
  payment_id, payment_status, payment_methods, uploaded_bytes, uploaded_objects, opened_at, archived_at, lost_at,
  tapes:[{label, verified_at}]}
extension = {id, days, status:"pending"|"applied"|"cancelled", created_at, applied_at}
```
`total_price_cents` = sum of the non-cancelled copies' prices. Drop copy errors: 409 `copy_paid`,
`payment_in_progress`, `last_copy`, `invalid_state`. Extension: one payment per open copy at its
snapshotted staging rate (purpose `staging_extend`); the new expiry applies when all are paid; 409
`extension_pending` while one waits; sealing cancels a pending extension.

### Objects: one ciphertext, N destinations (status `open` only for writes)
```
POST   /vaults/{id}/objects {kind:"data"|"manifest",size} -> 201 {object_id,part_size,part_count,copies:[{copy_id}]}
POST   /vaults/{id}/objects/{oid}/parts {part_numbers:[int], copy_ids?:[uuid]} -> {copies:[{copy_id, urls:[{part_number,url,expires_at}]}]}
POST   /vaults/{id}/objects/{oid}/complete {sha256, copies:[{copy_id, parts:[{part_number,etag}]}]} -> object
DELETE /vaults/{id}/objects/{oid}           (aborts or deletes in every copy)
GET    /vaults/{id}/objects                 -> list of object
GET    /vaults/{id}/manifest                -> {object_id, copy_id, url, expires_at}  (latest complete manifest, any status)
```
`object = {id,kind,size,sha256,status:"uploading"|"complete",copies:[{copy_id,status}],created_at}`.
The client encrypts each file once and PUTs the identical ciphertext to every copy's presigned part URLs
(each signed for that provider's endpoint), then completes all copies (in one call or several:
already complete copies are skipped). The object is `complete` when every open copy has it with the
same size. `size` is the declared ciphertext size (1 B - 5 TiB); quota is checked against
`used + declared of in-flight uploads + declared` (422 `quota_exceeded`). Real sizes are read from S3:
larger than declared -> 422 `size_exceeds_declared`; copies of different sizes -> 422
`copy_size_mismatch`; in both cases the whole object is deleted and the file must be uploaded again.
A sha256 different from an earlier call -> 422 `sha256_mismatch`; a wrong part list -> 422
`upload_incomplete`; an unreachable provider bucket -> 502 `storage_unavailable`. `part_size` >= 16 MiB
(MiB-aligned, grown so `part_count` <= 10 000); <= 1000 part numbers per call; URLs live `PRESIGN_TTL`.
Writes on a vault that is not `open` (or past expiry) -> 409 `vault_not_open`. A new manifest supersedes
older ones in every copy. Manifests stay in each provider's bucket after archival.

### Seal and archive code
```
POST /vaults/{id}/seal                 -> vault       (free; open -> sealed; idempotent)
POST /vaults/{id}/archive-code/reveal  -> {code}     (sealed|archived, until acknowledged)
POST /vaults/{id}/archive-code/ack     -> 204
```
Seal requires a completed manifest and no `uploading` objects (aborted if older than the request). Every
complete object is HEADed in every open copy's bucket (missing -> 409 `object_missing`, sizes differ ->
409 `copy_size_mismatch`); `archive_bytes` = sum of sizes. In one transaction: vault and its open copies
`sealed`, archive code generated, one archive job per copy in its provider's queue. Reveal: 409
`invalid_state` before seal, 410 `code_acknowledged` after ack. Ack is idempotent.

### Payments
```
GET  /payments            -> list of payment (own)
GET  /payments/{id}       -> payment   (polling also confirms: card session retrieval / chain look-up, throttled)
POST /payments/{id}/method {method:"card"|"bitcoin"} -> payment with checkout_url or bitcoin quote
GET  /payments/return?result=success|cancel   (static page Stripe Checkout redirects to)
GET|POST /dev/pay/{id}      (CARD_GATEWAY=mock: Pay / Fail page; form action=pay|fail)
GET|POST /dev/bitcoin/{id}  (ESPLORA_URL=mock: form action=seen|underpaid|custom(sats)|confirm_one|confirm)
```
```
payment = {id, provider_id, purpose:"vault"|"staging_extend"|"restore", vault_id, vault_copy_id, restore_id,
  extension_id, amount_cents, currency, method:"card"|"bitcoin"|null,
  status:"pending"|"confirming"|"paid"|"failed"|"expired"|"needs_review", checkout_url,
  bitcoin:{address, amount_sats, rate, expires_at, txid, confirmations, received_sats, required_confirmations,
           network, uri, status:"open"|"seen"|"confirmed"|"expired"|"superseded"|"reviewed"}|null,
  methods_available:["card"?,"bitcoin"?], review_reason:null|"underpaid"|"late"|"superseded_quote",
  expires_at, created_at, paid_at}
```
Payments are created without a method; the app lets the customer pick card or Bitcoin per payment
(`methods_available`, empty while the provider is suspended). `POST /method` also retries a `failed` or
`expired` payment and re-quotes an expired quote on the same id, and switches method before paying
(an open card checkout is closed at Stripe; open quotes become `superseded`). Errors: 409
`invalid_state` (paid, or the target was cancelled/expired), `payment_in_progress`
(`confirming`/`needs_review`), `provider_suspended`, `bitcoin_address_busy`; 422 `method_unavailable`;
502 `payment_provider_error`, `rate_unavailable`. Unpaid payments expire at `expires_at` (`PAYMENT_TTL`
1 h after creation / card checkout; the quote expiry for Bitcoin).
Confirmation is idempotent and applies its effect in the same transaction: `vault` -> the copy counts
as paid, the vault opens when all are; `staging_extend` -> the extension applies when all its payments
are paid; `restore` -> restore `queued`, `due_at` set. An effect that can no longer apply (vault deleted,
copy dropped, restore expired) is logged: the money is with the provider, who refunds it.
The app opens `checkout_url` in the system browser, or shows the Bitcoin address/amount/QR (`uri`), and
polls `GET /payments/{id}` every 2 s.

### Restores
```
POST /restores/lookup {code} -> {vault:{id,name,archive_bytes,sealed_at,status}, copies:[restore_option]}
POST /restores {vault_id, code, copy_id, speed:"h24"|"d7"|"d30"} -> 201 {restore, payment}   (paid to that copy's provider)
GET  /restores    GET /restores/{id}
GET  /restores/{id}/objects  -> list of {id,kind,size,sha256,url,expires_at}        (status ready)
```
`restore_option = {id, copy_id (= id), provider:{id,public_name,country}, status:"sealed"|"archived", available,
unavailable_reason:null|"provider_suspended", restore_rates_cents_per_tb, restore_prices_cents:{h24?,d7?,d30?},
restore_download_days, last_verified_at}` (lost and cancelled copies are not offered).
`restore = {id,vault_id,vault_name,copy_id,vault_copy_id,provider:{id,public_name,country},status,speed,price_cents,
bytes,payment_id,paid_at,due_at,ready_at,download_expires_at,failure_reason,created_at}`.
Errors: lookup miss 404 `code_not_found`; wrong code 403 `invalid_code`; a copy that cannot be restored
409 `copy_unavailable`; suspended provider 409 `provider_suspended`; second active restore 409
`restore_active`; a tier the copy's provider does not offer 422 `restore_speed_unavailable` (unknown
speed 422 `validation_failed`). Lookup and create share a rate limit (10/15 min per user, 30 per IP;
429 `rate_limited`); codes are compared in constant time against every sealed/archived vault of the user,
in any case, with or without dashes (Crockford aliases). A restore from a `sealed` copy waits in `queued`
until that copy is archived (the provider's claim -> 409 `vault_not_archived`). Downloads are the
restored objects (restoring provider's bucket) plus the manifest of the same copy.

### Transfers
```
POST   /vaults/{id}/transfers   {email} -> 201 transfer   (status sealed|archived, no active restore)
GET    /transfers?direction=incoming|outgoing
POST   /transfers/{id}/accept   POST /transfers/{id}/decline   DELETE /transfers/{id} (sender cancels)
```
`transfer = {id,vault_id,vault_name,archive_bytes,from_email,to_email,status:"pending"|"accepted"|"declined"|"cancelled"|"expired",created_at,expires_at}`.
Invitation expires after 14 days. The recipient must have an account with that verified email.
Accepting moves ownership; the archive code and key do not change (the sender hands them over out of band).
`direction` defaults to `incoming` (matched on the caller's email). accept/decline -> 200 transfer,
DELETE -> 204; only the recipient may accept/decline and only the sender may cancel (404 otherwise);
an expired invitation -> 410 `transfer_expired`; accepting with an unverified email -> 403
`email_not_verified`. One pending transfer per vault (409 `transfer_pending`). A restore in
`pending_payment|queued|in_progress` blocks transfer (409 `restore_active`); a `ready` restore does
not — its downloads stay with the user who paid for it until they expire.

### Provider operations — `/v1/provider/...` (the caller's own provider only)
Every handler resolves the provider from the authenticated user (never from the request) and every
query filters by that provider id; anything of another provider is 404 `not_found`. Accounts without a
provider get 404 `not_found` on every `/v1/provider/...` route (except `POST /provider`).
```
POST   /provider                       -> 201 provider (draft; 409 provider_exists; admins 403)
GET    /provider                       -> provider
PUT    /provider                       {public_name?,country?,languages?,description?,contact_email?,contact_phone?,pricing?} -> provider
PUT    /provider/storage               {endpoint,region?,bucket,access_key?,secret_key?,force_path_style} -> provider
POST   /provider/storage/check         -> provider (re-runs the check, records last_check)
PUT    /provider/payments/stripe       {restricted_key} -> provider       DELETE -> provider
PUT    /provider/payments/bitcoin      {xpub} | {address} -> provider     DELETE -> provider
POST   /provider/submit                -> provider
POST   /provider/verification          {all_available:true} | {lost:[{vault_copy_id, summary, report}]} -> provider
GET    /provider/stats                 -> {hosted_bytes, staging_used_bytes, copies_by_status, income_by_month:[{month:"YYYY-MM",amount_cents,payments}],
                                           archive_jobs:{queued,claimed,failed}, restore_jobs:{queued,in_progress,overdue}, tapes, payments_needing_review}
GET    /provider/copies?status=        -> list of {id,vault_id,status,quota_bytes,archive_bytes,total_cents,created_at,opened_at,sealed_at,
                                           archived_at,lost_at,orphaned,tapes:[tape_copy]}
GET    /provider/payments?status=&method=&purpose=   GET /provider/payments/{id}   -> provider_payment
POST   /provider/payments/{id}/accept  {note?}   (needs_review -> paid)
POST   /provider/payments/{id}/reject  {note?}   (needs_review -> failed)
GET    /provider/tapes?q=   POST /provider/tapes {label,generation,capacity_bytes,location?,notes?}   GET|PATCH /provider/tapes/{id}
GET    /provider/archive-jobs?status=   GET /provider/archive-jobs/{id}
POST   /provider/archive-jobs/{id}/claim
GET    /provider/archive-jobs/{id}/objects      -> list of {id,kind,size,sha256,url,expires_at} (this copy, presigned GET)
POST   /provider/archive-jobs/{id}/complete     {tapes:[{tape_id,position?,notes?}], verified?:true}
POST   /provider/archive-jobs/{id}/fail         {reason}
GET    /provider/restore-jobs?status=   GET /provider/restore-jobs/{id}   (with tapes + objects)
POST   /provider/restore-jobs/{id}/claim
POST   /provider/restore-jobs/{id}/objects/{oid}/upload    -> {part_size,part_count}
POST   /provider/restore-jobs/{id}/objects/{oid}/parts     {part_numbers} -> {urls}
POST   /provider/restore-jobs/{id}/objects/{oid}/complete  {parts,sha256}
POST   /provider/restore-jobs/{id}/ready
POST   /provider/restore-jobs/{id}/fail         {reason}
```
`provider_payment = payment + {reviewed_at, review_note}` (no customer identity). PUT `/provider` is partial;
`pricing`, when sent, replaces the price list (validated). Storage: `invalid_endpoint`, `storage_check_failed`
(422, nothing stored), `storage_in_use` (409: moving endpoint/bucket while staging objects or restores
live there; credential rotation is fine); omitting both keys keeps the stored ones. Stripe: 422
`invalid_stripe_key` (not `rk_live_`/`rk_test_`), `stripe_check_failed`. Bitcoin: 422 `invalid_bitcoin_key`,
`invalid_bitcoin_address`, `wrong_network`. Credential checks: 20 per 15 min per provider (429).

Tapes belong to a provider; `label` is upper-cased, unique per provider (409 `label_taken`).
`tape = {id,label,generation,capacity_bytes,used_bytes,copy_count,orphaned_bytes,orphaned_copy_count,location,notes,created_at,updated_at,copies?}`;
`tape_copy = {id,tape_id,tape_label,tape_location,vault_id,copy_id,archive_bytes,position,notes,verified_at,created_at,orphaned_at}`.
`archive_job = {id,vault_id,copy_id,copy_status,status,archive_bytes,object_count,sealed_at,claimed_by,claimed_at,
completed_at,failure_reason,cancel_reason,cancelled_at,created_at,tapes:[tape_copy]}` and
`restore_job = {id,vault_id,copy_id,copy_status,status,speed,price_cents,bytes,paid_at,due_at,ready_at,download_expires_at,
claimed_by,claimed_at,failure_reason,cancel_reason,cancelled_at,created_at,tapes?,objects?:[{id,kind,size,sha256,status:"pending"|"uploading"|"complete"}]}`
carry no vault name and no customer identity: a provider sees vault id, copy id, sizes and object
hashes. Work queues are oldest first; `GET /provider/restore-jobs` without `status` omits unpaid ones.
Claim: `queued|failed -> claimed` (idempotent for the same user). `objects`, `complete`, `fail` need
`claimed` (409 `job_not_claimed`). Complete: 1-10 tapes of this provider (422 `unknown_tape`),
`verified:false` refused; records the tape copies, the job `done`, the copy `archived`; the vault becomes
`archived` when all its live copies are; this copy's data objects leave the provider's bucket (manifest
kept); the customer is emailed once the whole vault is archived. Restore jobs as before: `upload`
(re)starts one data object (409 `already_complete`), `complete` rejects a sha256/size mismatch and
re-hashes objects <= `RESTORE_HASH_MAX_BYTES` (422 `sha256_mismatch`/`size_mismatch`), `ready` needs all
objects (409 `objects_missing`) and sets `download_expires_at = now + restore_download_days` of the copy,
`fail {reason}` purges and emails the customer (refund is the provider's matter). Provider writes are
audited with the provider id.

On-disk bundle layout for tape (self-describing, written by the desktop app's provider mode):
```
<vault_id>/vault.json            vault id, copy id, object list (id, kind, size, sha256)
<vault_id>/objects/<object_id>   ciphertext, byte-identical to staging
```

### Monthly verification and incidents
- `next_due_at` = `last_verified_at` + 1 month (first: first approval + 1 month). Reminder mails 7 days
  and 1 day before (kind `provider_verification_reminder`); overdue -> `delisted` by the job (kind
  `provider_delisted`). Verifying (`approved` or `delisted`, also `suspended` once approved) records a
  verification and returns a delisted provider to `approved`.
- `{all_available:true}` asserts every hosted tape is available; `{lost:[...]}` declares copies lost
  (only `sealed|archived` copies of this provider; summary 1-300, public report 1-10 000 chars). A lost
  copy: status `lost`, its archive job cancelled (`copy_lost`), active restores from it `failed`
  (`copy_lost`), its staging purged, the customer emailed (kind `copy_lost`), and an incident (grouped by
  identical summary + report, with `vault_copies_affected`) added to the public history. Incidents can
  never be edited or deleted by the provider; a platform admin can annotate them (`admin_note`).
- History numbers are computed by the server: `first_vault_at` (first copy opened), `sealed_bytes_total`
  (copies sealed, archived or lost), `verifications_done`, `verifications_expected` (whole months since
  first approval).

### Platform admin — `/admin/v1`, `role = admin` required
```
GET  /stats
GET  /users?q=   GET /users/{id}   PATCH /users/{id} {disabled}
GET  /vaults?status=&provider_id=&q=   GET /vaults/{id} -> {vault: admin_vault, archive_jobs:[archive_job], restores:[restore]}
GET  /payments?status=&purpose=&method=&user_id=&vault_id=&provider_id=   (read-only)
PUT  /platform {size_tiers_gb, period_days, max_providers_per_vault}  -> platform (as GET /v1/platform)
GET  /providers?status=&q=  -> [admin_provider]   GET /providers/{id} -> admin_provider_detail
POST /providers {owner_email, owner_name?, owner_locale?, ...profile fields of PUT /v1/provider}
     -> 201 admin_provider_detail + {owner_created, setup_mail_sent}
PATCH /providers/{id} {public_name?, country?, languages?, description?, contact_email?, contact_phone?, pricing?}
     -> admin_provider_detail
DELETE /providers/{id} {confirm_name}  -> {deleted, provider_id, public_name, status, owner_user_id, owner_email,
                                          owner_account_kept:true, tapes_deleted, verifications_deleted, note}
POST /providers/{id}/approve {note?} | /reject {note} | /suspend {note} | /reinstate
POST /providers/{id}/incidents/{iid}/annotate {note}
GET  /audit-log?action=&target_type=&target_id=
```
`GET /stats -> {users:{total,verified,disabled,deleted}, providers_by_status, vaults_by_status, copies_by_status,
vaults_by_copies:{"1","2","3"}, staging_used_bytes, archived_bytes, orphaned_tape_bytes, payments_paid_cents_total,
payments_paid_cents_30d, incidents, archive_jobs:{queued,claimed,failed}, restore_jobs:{queued,in_progress,overdue},
tapes, payments_needing_review}` (payment sums are money that went to providers).
`admin_user = user + {disabled, vault_count, deleted_at}`; PATCH `{disabled}` revokes refresh tokens; an admin
cannot disable itself (409 `cannot_disable_self`); a deleted account cannot change (409 `account_deleted`).
`admin_vault = vault + {owner_id, owner_email, purged_at, deleted_at, owner_deleted_at}`.
`admin_payment = payment + {user_id, user_email, card_gateway, card_ref, reviewed_at}`. Approving needs a
complete provider (422 `provider_incomplete`); a transition not allowed from the current status -> 409
`invalid_state`. Every admin write is audited. `audit_entry = {id,actor_id,actor_email,action,target_type,target_id,details,ip,created_at}`.
Platform admins cannot read provider secrets, cannot move money and have no `/v1/provider` access.
Provider delete (hard delete, for test and abandoned providers): `confirm_name` must be the exact public name
(the provider id if it has no name; 422 `validation_failed` if missing, `confirmation_mismatch` if different).
Allowed only for a provider that never held customer data or money: any vault copy (any status), payment
(any status), Bitcoin quote, archive job, restore, tape copy or incident -> 409 `provider_in_use` with the
counts in the message (suspend instead). In one transaction (provider row locked): audit rows that pointed at
the provider are kept, detached (`provider_id` NULL, the id copied to `details.provider_id`); empty tapes,
verification records and the provider row (profile, sealed secrets, storage and payment settings) are
deleted. The owner's user account stays as a plain account without a provider. Audited `provider.delete`
(name, id, status, owner id and email).

`admin_provider = provider + {owner_email, deleted_at}` (check results and hints, never secrets);
`admin_provider_detail = admin_provider + {owner:{id,email,name,locale,email_verified,disabled,deleted,created_at},
usage:{vaults, vault_copies, copies_by_status, payments, payments_paid, paid_cents, bitcoin_quotes, archive_jobs,
restores, tapes, tape_copies, incidents}, delete_blockers:[string] (empty: DELETE would be allowed),
activity:[audit_entry] (newest 100 provider.* entries of this provider)}`. Every provider endpoint below answers it.
Admin-created providers (`POST /providers`): status `draft`, owned by the account with `owner_email`. Without such an
account one is created (role `user`, random unusable password, e-mail not verified, name `owner_name` | public name |
the e-mail's local part, locale `owner_locale`, default `ro`) and mailed (kind `provider_account_created`,
"Contul tău de furnizor ZeroBunker a fost creat") a password set-up code: a `reset` e-mail code valid 7 days, used
with `POST /v1/auth/password/reset` ("Am uitat parola" in the app; that screen requests a fresh code, which replaces
it), plus the next steps (configure storage and payments, submit for review). An existing account gets a notice
instead. 409 `provider_exists` (the account already owns a provider), `owner_is_admin`, `account_disabled`,
`account_deleted`. `contact_email` defaults to `owner_email`. Audited `provider.create_by_admin` (owner id and e-mail,
`owner_created`, the fields set and their values).
Profile fields on `POST`/`PATCH /providers...` are validated by the very function behind `PUT /v1/provider` (same
rules, same messages; pricing replaced as a whole). Credentials and provider-owned settings are refused with 422
`field_not_editable` (`storage`, `payments`, `stripe`, `bitcoin`, keys, `xpub`, `status`, ...): storage, Stripe and
Bitcoin are entered by the provider in the app; admins only ever see check results and hints. Other unknown fields:
422 `validation_failed`. `PATCH` is partial (422 if empty); unchanged values are not written or audited. Unlike the
provider's own edit, an admin rename or country change does not send an approved/delisted provider back to `pending`
(the admin is the reviewer); like it, new prices apply to new vaults only (copies keep their price snapshot). The owner
is mailed which fields changed (kind `provider_edited_by_admin`). Audited `provider.update_by_admin`
`{changed, old, new}` (non-secret values only).
Approval needs status `pending` (the provider submits it from the app; drafts and rejected providers are not
approvable) and nothing in `missing_for_submit` (profile, pricing, a passing storage check and a payment method:
422 `provider_incomplete`), so a provider created by an admin is approvable only after its owner configured storage
and payments and submitted it.

Payment notifications (`NOTIFY_PAYMENTS`, default true): when a payment becomes `paid` — by any path, all of
which go through the one confirmation function (card checkout retrieval by poll or job, Bitcoin
confirmations, a provider accepting a payment in review) — the same transaction adds one row per audience
to the `payment_notifications` outbox (`admin`, `provider`); the mails go out right after commit and the
background job retries what is left (claimed with a 15 min lease by an atomic update, so concurrent senders
never send a row twice; marked `sent_at`; up to 8 attempts). Mail errors never affect the payment.
- Admins (kind `payment_admin`, "Plată nouă"): every enabled, non-deleted `role = admin` account plus
  `ADMIN_NOTIFY_EMAILS` (locale `ro`): amount, method, purpose, payment and vault ids, provider name and id,
  the customer's account e-mail and whether it is their first paid payment.
- Provider (kind `payment_provider`, "Ai primit o plată"): the owner's account e-mail and locale (the
  provider's contact e-mail if the owner account was deleted): amount, method, purpose, payment and vault ids
  (restore: the restore job id and due time), whether it was accepted after review, and what to do next.
  Never the customer's identity (same data as `provider_payment`).
Admin accounts are created with `zerobunkerd admin create`.

Common error codes: `unauthorized`, `invalid_token`, `forbidden`, `account_disabled`, `not_found`,
`validation_failed`, `invalid_json`, `rate_limited`, `email_taken`, `invalid_credentials`, `invalid_code`,
`email_not_verified`, `invalid_state`, `vault_not_open`, `quota_exceeded`, `object_not_uploading`,
`upload_incomplete`, `size_exceeds_declared`, `copy_size_mismatch`, `uploads_in_progress`,
`manifest_required`, `object_missing`, `no_manifest`, `code_acknowledged`, `code_not_found`,
`restore_active`, `restore_not_ready`, `restore_speed_unavailable`, `copy_unavailable`, `transfer_pending`,
`transfer_expired`, `job_not_claimed`, `unknown_tape`, `label_taken`, `vault_not_archived`,
`already_complete`, `sha256_mismatch`, `size_mismatch`, `objects_missing`, `admin_not_deletable`,
`account_deleted`, `provider_has_copies`, `provider_in_use`, `confirmation_mismatch`, `provider_exists`, `owner_is_admin`, `field_not_editable`, `provider_incomplete`, `provider_unavailable`,
`provider_suspended`, `last_payment_method`, `invalid_endpoint`, `storage_check_failed`, `storage_in_use`,
`storage_not_configured`, `storage_unavailable`, `invalid_stripe_key`, `stripe_check_failed`,
`invalid_bitcoin_key`, `invalid_bitcoin_address`, `wrong_network`, `method_unavailable`,
`payment_in_progress`, `bitcoin_address_busy`, `rate_unavailable`, `copy_paid`, `last_copy`,
`extension_pending`, `payment_provider_error`, `internal`.

### Background jobs (inside `zerobunkerd`)
One loop every `JOBS_INTERVAL` (1 min) guarded by a Postgres advisory lock; `serve --no-jobs` disables it.
In order: poll card checkouts (pending, and expired within 2 h); watch Bitcoin quote addresses; expire
unpaid payments past `expires_at` (after a last look at the checkout / chain; open card checkouts are
closed at Stripe); send pending payment notifications; delete abandoned pending vaults (24 h); monthly verification reminders and delisting;
staging expiry warnings (48 h, 24 h) and expiry; purge expired vaults after 48 h (every copy's bucket);
retry failed purges (deleted vaults, archived and lost copies' data objects, failed/expired/cancelled
restores); abort uploads open > 48 h; expire restore downloads; expire transfers; delete email codes and
refresh tokens 24 h after they stopped being usable (a revoked token of a live family is kept).
Mails are logged by kind and user id only, never addresses, names or bodies.

### Dev environment
`make dev-up` starts Postgres (54329), MinIO (9000 S3 / 9001 console; buckets `zerobunker-staging` and
`zerobunker-staging-2`) and Mailpit (SMTP 1025, UI 8025). `make dev-reset-db` wipes an older dev schema.
`make run` serves the API on 8080 with the mock card gateway, mock Bitcoin (testnet, rate 90 000 EUR)
and SMTP to Mailpit. `make dev-admin` creates the platform admin `ops@krakiun.local` / `operator-dev-pass`;
`make dev-provider` creates the APPROVED demo providers "Krakiun Vault" (RO, `provider1@krakiun.local`,
bucket `zerobunker-staging`, 50 c/TB/day, 2500 c/TB archive, restore d7 1000 c/TB, Bitcoin xpub) and
"Nordlicht Tape" (DE, `provider2@krakiun.local`, bucket `zerobunker-staging-2`, 40 c/TB/day, 3000 c/TB,
restore h24 4000 / d30 800 c/TB, 14 download days, single Bitcoin address), password `provider-dev-pass`,
and the customer `customer@krakiun.local` / `customer-dev-pass`. All are public DEV-ONLY values.
`GET /healthz` -> `{"status":"ok"}`. CORS allows `tauri://localhost`, `http(s)://tauri.localhost`,
`http://localhost:1420|1421|1422` and the same ports on `127.0.0.1` in dev (`CORS_ALLOWED_ORIGINS` otherwise).
All env vars: `deploy/.env.example`. OpenAPI: `api/openapi.yaml` (kept in sync with the router by a test).
