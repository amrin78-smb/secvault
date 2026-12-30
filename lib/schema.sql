-- SecVault database schema
-- Every statement uses CREATE TABLE IF NOT EXISTS / IF NOT EXISTS — safe to re-run on every update.
-- NEVER use DROP TABLE here — destructive and irreversible in production.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ─────────────────────────────────────────
-- SETTINGS
-- ─────────────────────────────────────────

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- When the 30-day trial started. See lib/productLicense.js.
--
-- ⛔ `ON CONFLICT DO NOTHING` IS LOAD-BEARING TWICE OVER. It is what stops
-- every deploy restarting the trial clock (schema.sql re-runs on every update),
-- and it is what makes the value mean "the day this install began" rather than
-- "the day it was last upgraded".
--
-- ⛔ ON AN INSTALL THAT PREDATES LICENSING, THIS DATES THE TRIAL TO THE DEPLOY
-- THAT INTRODUCED IT, AND THAT IS CORRECT. The alternative — deriving the date
-- from the oldest row in the database — would date the reference deployment to
-- months before licensing existed and expire it the moment it upgraded, locking
-- a running customer out of their own platform on the strength of a rule that
-- did not exist when they installed. A trial starts when the trial starts.
--
-- Deleting this row does NOT buy a fresh 30 days: productLicenseData.js then
-- re-derives the date from the first user account. That derivation is the
-- anti-tamper path, not the normal one.
INSERT INTO settings (key, value) VALUES ('install_date', now()::text)
  ON CONFLICT (key) DO NOTHING;

-- ─────────────────────────────────────────
-- USERS (RBAC — admin vs viewer)
-- ─────────────────────────────────────────
-- Local-admin identity used to live entirely in `settings`
-- (admin_username/admin_password_hash, a single global identity with no
-- role concept). This table replaces that with real per-user rows so more
-- than one person can have their own login, and so a login can be
-- read-only. `lib/migrate.js` migrates any existing settings-based admin
-- identity into a row here on first run after upgrade — see
-- seedUsers() there. No CHECK constraint on `role`, same
-- convention as every other enum-like column in this file — validated in
-- application code only (see lib/rbac.js).
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  -- ⛔ Three roles since v2.110.0. The default was 'viewer', a role that no
  -- longer exists and now grants NOTHING — see lib/rbac.js. The app always
  -- passes a role explicitly, so this default is a safety net for a manual
  -- INSERT; it names the least-privileged ASSIGNABLE role.
  role TEXT NOT NULL DEFAULT 'operator', -- 'super_admin' | 'admin' | 'operator'
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);


-- ─────────────────────────────────────────
-- MULTI-FACTOR AUTHENTICATION (v2.111.0)
-- ─────────────────────────────────────────

-- ⛔ ONE ROW PER USER, and it is a SECRET-BEARING TABLE. It holds the TOTP
-- ─────────────────────────────────────────
-- LDAP GROUP -> ROLE MAPPING (v2.134.0)
-- ─────────────────────────────────────────
-- Which SecVault role a directory user gets. Before this, ANY successful LDAP
-- bind returned a hardcoded 'admin' — every person in the directory was an
-- administrator of the firewall-management platform.
--
-- ⛔ AN EMPTY TABLE IS AN INSTRUCTION, NOT AN ABSENCE. Zero rows means "legacy
-- mode": grant admin as before, and say so loudly. One row means an
-- administrator has expressed an intent, and a user in no mapped group is
-- refused. See resolveRole() in lib/ldapRoles.js — the two states must never be
-- collapsed, or the upgrade that delivered this feature would lock every
-- existing LDAP install out of its own platform.
--
-- ⛔ `group_dn_normalised` CARRIES THE UNIQUENESS, not `group_dn`. AD DNs are
-- case-insensitive and tolerate spaces around the commas, so an operator
-- pasting one out of ADUC will not match the byte sequence the directory
-- returns. Storing both keeps the operator's own spelling on screen while
-- comparison and uniqueness use the canonical form — without it the same group
-- could be mapped twice, to two different roles, and which one won would depend
-- on row order.
CREATE TABLE IF NOT EXISTS ldap_role_mappings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  group_dn TEXT NOT NULL,
  group_dn_normalised TEXT NOT NULL UNIQUE,
  -- No CHECK constraint, same convention as users.role — validated in
  -- application code against ASSIGNABLE_ROLES (lib/rbac.js).
  role TEXT NOT NULL,
  description TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Its own table, holding no secret — a group DN is not sensitive, and seeing
-- which groups map to which role is exactly what a diagnostic query is for.

-- ⛔ THE NAME IS NOW A MISNOMER AND THAT IS A DELIBERATE TRADE (v2.206.0).
-- This table holds mappings for EVERY directory provider, not only LDAP —
-- `provider` below says which. .ai-codex/entra-sso-proposal.md proposed
-- renaming it to `directory_role_mappings` with a compatibility view; that was
-- rejected during implementation. A rename needs a non-idempotent
-- `ALTER TABLE ... RENAME`, which must then be guarded by a DO block against
-- pg_class, plus a view and duplicate grants — and lib/migrate.js sends this
-- whole file as ONE multi-statement batch, where any error aborts the entire
-- migration. A misleading table name is cosmetic; a migration that aborts
-- half-way on a live firewall platform is not. Columns are additive and
-- idempotent, so that is what this does.
--
-- ⛔ `provider` DEFAULTS TO 'ldap', which is what makes this safe on an
-- existing install: every row already in the table was an LDAP mapping, so the
-- default states a fact rather than guessing one.
ALTER TABLE ldap_role_mappings
  ADD COLUMN IF NOT EXISTS provider TEXT NOT NULL DEFAULT 'ldap';
-- The operator's own label for an Entra group. ⛔ DISPLAY ONLY, NEVER MATCHED:
-- an Entra group id is a GUID and unreadable, so the panel is unadministrable
-- without a name beside it — but a display name is mutable in Entra and two
-- groups may share one, so matching on it would be both unstable and ambiguous.
ALTER TABLE ldap_role_mappings
  ADD COLUMN IF NOT EXISTS display_name TEXT;
-- ⛔ UNIQUENESS IS PER PROVIDER. It used to be a column-level UNIQUE on
-- group_dn_normalised alone, which would let an LDAP DN and an Entra GUID
-- collide in one index — and, worse, would stop the same group key being
-- mapped under two providers even where that is legitimate. The old
-- constraint's generated name is dropped IF EXISTS so this is re-runnable.
ALTER TABLE ldap_role_mappings
  DROP CONSTRAINT IF EXISTS ldap_role_mappings_group_dn_normalised_key;
CREATE UNIQUE INDEX IF NOT EXISTS uq_directory_mapping
  ON ldap_role_mappings (provider, group_dn_normalised);

-- MFA secrets. This table holds the TOTP
-- shared secret (encrypted with the same AES-256-GCM as device_credentials,
-- via lib/credStore.js) and bcrypt hashes of the recovery codes. It must NEVER
-- be granted to claude_readonly / nocvault_readonly — same rule as
-- device_credentials, credential_profiles and notification_channels. There is
-- deliberately no GRANT for it in lib/schema-grants.sql.
CREATE TABLE IF NOT EXISTS user_mfa (
  user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  secret_encrypted TEXT NOT NULL,
  secret_iv TEXT NOT NULL,
  -- false while enrolment is in progress: a secret exists and has been shown,
  -- but the user has not yet proved they can generate a code from it.
  -- ⛔ Login must require a code only when this is TRUE, or a half-finished
  -- enrolment locks the account out.
  enabled BOOLEAN NOT NULL DEFAULT false,
  confirmed_at TIMESTAMPTZ,
  -- ⛔ SINGLE-USE ENFORCEMENT. The last time-step successfully accepted for this
  -- user. A code is valid for up to 90s (±1 step); without this, anyone who
  -- observes a code can replay it inside that window. NULL means NEVER USED —
  -- not step 0, which is a real counter from 1970.
  last_counter BIGINT,
  -- Set by a Super Admin: this account must use MFA. Enforcement is a forced
  -- enrolment, never a refused login — flagging a user must not lock out
  -- someone who has not enrolled yet.
  required BOOLEAN NOT NULL DEFAULT false,
  -- bcrypt hashes, one per unused recovery code. A used code is REMOVED from
  -- the array rather than marked, so the count is always the number that still
  -- work.
  recovery_codes JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ⛔ COLUMN ADDITIONS NEED THEIR OWN ALTER. CREATE TABLE IF NOT EXISTS guards
-- table creation only and silently leaves an already-deployed server on the old
-- shape — this file documents that rule and it applies to itself.
ALTER TABLE users ALTER COLUMN role SET DEFAULT 'operator';

-- ─────────────────────────────────────────
-- SEGMENTATION INTENT (Phase 3, v2.113.0)
-- ─────────────────────────────────────────

-- What the operator SAYS should be true between two zones. The declared half
-- of the matrix; the measured half is computed at read time from
-- firewall_rules + the syslog rollups by lib/engines/segmentation.js.
--
-- ⛔ FLEET-LEVEL, NOT PER-DEVICE. zone_classifications is (device_id, zone_name)
-- because a zone name means something different on each firewall. An intent is
-- a statement about the NETWORK ("branch must not reach cardholder"), so it is
-- keyed on the zone names alone and evaluated against every device that has a
-- rule touching them.
--
-- ⛔ There is deliberately no stored VERDICT column. A verdict is a function of
-- the current rulebase and the current traffic window; storing one would let it
-- go stale and be read as fact — the same reason rule analysis is recomputed
-- rather than cached.
CREATE TABLE IF NOT EXISTS segmentation_intents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  source_zone TEXT NOT NULL,
  dest_zone TEXT NOT NULL,
  -- 'deny' = must not be able to reach; 'allow' = is expected to work.
  -- ⛔ Both directions matter: an allow-intent that nothing permits is a broken
  -- expectation, and that is a finding too.
  expectation TEXT NOT NULL DEFAULT 'deny',
  note TEXT,
  created_by TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (source_zone, dest_zone)
);

CREATE INDEX IF NOT EXISTS idx_segmentation_intents_src ON segmentation_intents(source_zone);

-- ─────────────────────────────────────────
-- APPLICATION-CENTRIC VIEW (Phase 1, v2.124.0)
-- ─────────────────────────────────────────
--
-- A business application is a named set of FLOWS — (source, destination,
-- service). The competitive point of this feature is NOT the map; both Tufin
-- (SecureApp) and AlgoSec (AppViz) ship one. It is that theirs is DECLARED and
-- never re-verified — accurate the day it is typed, decaying silently after,
-- with no statement of what it could not check. This one is re-evaluated
-- against the collected rulebase on every read.
--
-- ⛔ SAME SHAPE AS segmentation_intents, DELIBERATELY: declared intent,
-- evaluated two ways, honest about coverage — moved from ZONE granularity to
-- FLOW granularity. Segmentation is the proof the pattern works here.
--
-- ⛔ NO STORED VERDICT COLUMN, and no cached list of matching rules. A verdict
-- is a function of the current rulebase and traffic window. Storing one lets it
-- go stale and be read as fact, which is precisely the defect this feature
-- exists to beat the competition on.
--
-- ⛔ NOT TO BE CONFUSED WITH syslog_app_hourly.application, which is the VENDOR
-- L7 APP-ID (live top values: 'ssl', 'dns-base', 'ping', 'quic-base'). That is
-- a protocol fingerprint, not a business application, and the two must never
-- share a label in the UI.
CREATE TABLE IF NOT EXISTS applications (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  -- The BUSINESS owner, free text. Deliberately NOT a users(id) FK: the person
  -- accountable for an application is usually not a SecVault account holder,
  -- and making it one would force the wrong people into the user table.
  owner TEXT,
  criticality TEXT NOT NULL DEFAULT 'normal',   -- 'critical' | 'normal'
  status TEXT NOT NULL DEFAULT 'active',        -- 'active' | 'retiring' | 'retired'
  note TEXT,
  created_by TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (name)
);

-- ⛔ src/dst ARE LITERAL ADDRESSES (CIDR or a single IP), NEVER VENDOR OBJECT
-- NAMES. network_objects is keyed BY DEVICE, so the same object name means
-- different things on different firewalls — a flow declared against one would
-- silently evaluate against nothing on the others. That is exactly the failure
-- zone_classifications had when it was briefly built as a single global table
-- and had to be rebuilt per-device the same day. The resolver already turns
-- each rule's object names into real ranges; the flow declares its range
-- directly and meets them there.
CREATE TABLE IF NOT EXISTS application_flows (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  src TEXT NOT NULL,
  dst TEXT NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'tcp',
  -- NULL/NULL means "every port of this protocol". Stored as an inclusive
  -- range so a single port is just start = end.
  port_start INTEGER,
  port_end INTEGER,
  -- ⛔ BOTH DIRECTIONS MATTER, same as segmentation_intents.expectation.
  -- An 'allow' flow that nothing permits is a BROKEN APPLICATION. A 'deny'
  -- flow that a rule permits is a VIOLATION. Neither is the absence of the
  -- other, and a schema with only one of them could express only half the
  -- question.
  expectation TEXT NOT NULL DEFAULT 'allow',
  note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_application_flows_app ON application_flows(application_id);


-- ─────────────────────────────────────────
-- CLOUD APPLICATION CATALOGUE (v2.125.0)
-- ─────────────────────────────────────────
--
-- Published address space for well-known SaaS/cloud providers, so a rule that
-- references `outlook.office365.com` or permits 52.112.0.0/14 can be NAMED
-- rather than sitting in the rulebase as an opaque string. Measured on the
-- reference fleet before this was built: 510 distinct FQDN address objects, of
-- which Microsoft's own endpoint feed names 152 (30%).
--
-- ⛔ A PROVIDER IS NOT AN APPLICATION. An address inside AWS's published ranges
-- tells you it is AWS — NOT that it is Salesforce, or anything else a customer
-- runs on AWS. Only some feeds carry a service breakdown (Microsoft 365 by
-- serviceArea, AWS by `service`), and where a feed gives none this column is
-- NULL. ⛔ Never synthesise a service label the source did not publish.
--
-- ⛔ THE FEED'S OWN GRANULARITY IS THE GRANULARITY WE MAY REPORT. Microsoft
-- publishes four service areas and 131 of the 152 live matches fall into its
-- catch-all "Microsoft 365 Common and Office Online". We can say Teams; we
-- cannot say Word, because Microsoft does not break it down that far.
--
-- ⛔ AN EMPTY CATALOGUE MEANS UNKNOWN, NEVER "NOT A CLOUD APP". SecVault is
-- built to install on segmented and air-gapped networks, where these feeds
-- cannot be fetched at all — that is the normal case for this product, not an
-- edge one. A lookup against an empty or stale catalogue must resolve to "we
-- do not know", the same rule every other unmeasured value in this schema
-- follows.
CREATE TABLE IF NOT EXISTS cloud_app_ranges (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  provider TEXT NOT NULL,          -- 'microsoft_365' | 'aws' | 'google_cloud' | 'cloudflare'
  -- The feed's OWN service label, verbatim. NULL when the feed publishes none.
  service TEXT,
  service_display TEXT,
  kind TEXT NOT NULL,              -- 'ip' | 'host'
  value TEXT NOT NULL,             -- a CIDR, or a (possibly wildcard) hostname
  -- Normalised inclusive bounds for kind='ip', so matching is arithmetic rather
  -- than text. NULL for kind='host'. IPv4 only today: the matcher is IPv4 and
  -- storing v6 rows it can never use would overstate coverage.
  range_start BIGINT,
  range_end BIGINT,
  -- Microsoft's Optimize/Allow/Default routing category. NULL elsewhere.
  category TEXT,
  -- The PUBLISHED ports for this endpoint set, verbatim ('80,443', '143, 587,
  -- 993, 995'). ⛔ These exist so "declare Microsoft 365" can build a flow from
  -- what Microsoft actually states rather than from a guess at 443 — a guessed
  -- port in a declared flow is a fabricated declaration, and it would be the
  -- operator's name on it. NULL where the publisher gives none, which is most
  -- of them: live, only 9 of 63 Microsoft sets carry both ports and IP ranges,
  -- and AWS/Google/Cloudflare publish no ports at all.
  tcp_ports TEXT,
  udp_ports TEXT,
  -- The source's own version stamp (M365 'latest', AWS/Google syncToken), so a
  -- reader can tell WHICH publication a row came from rather than only when we
  -- happened to fetch it.
  source_version TEXT,
  first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- ⛔ NULLS NOT DISTINCT because `service` is legitimately NULL for feeds that
  -- publish no breakdown (Cloudflare). Without it every sync would insert a
  -- duplicate "unknown service" row instead of refreshing one — the same trap
  -- documented on the syslog rollups, and the usual workaround (a sentinel
  -- string like 'unknown') is precisely the fabricated-value pattern this
  -- schema bans.
  CONSTRAINT uq_cloud_app_ranges UNIQUE NULLS NOT DISTINCT (provider, kind, value, service)
);

CREATE INDEX IF NOT EXISTS idx_cloud_app_ranges_ip
  ON cloud_app_ranges (range_start, range_end) WHERE kind = 'ip';
CREATE INDEX IF NOT EXISTS idx_cloud_app_ranges_host
  ON cloud_app_ranges (value) WHERE kind = 'host';

-- ⛔ COMPANION ALTERS, because CREATE TABLE IF NOT EXISTS GUARDS CREATION ONLY.
-- cloud_app_ranges shipped in v2.125.0, so every already-deployed server has the
-- table and would keep the old shape silently — the body of the CREATE above
-- still reads correctly in the diff, which is exactly what makes this easy to
-- repeat. The first query selecting these columns would then crash with
-- "column ... does not exist" on a server that looked like it had migrated.
ALTER TABLE cloud_app_ranges ADD COLUMN IF NOT EXISTS tcp_ports TEXT;
ALTER TABLE cloud_app_ranges ADD COLUMN IF NOT EXISTS udp_ports TEXT;

-- ─────────────────────────────────────────
-- DEVICE MANAGEMENT
-- ─────────────────────────────────────────

CREATE TABLE IF NOT EXISTS devices (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  vendor TEXT NOT NULL DEFAULT 'forcepoint',
  mgmt_method TEXT NOT NULL DEFAULT 'smc', -- 'api' | 'ssh' | 'smc' (the real, current dispatch set —
    -- see lib/adapters/index.js's ADAPTERS table. 'file' was never a real dispatched value; comment
    -- corrected 2026-07-23, found stale during a codebase-index audit)
  mgmt_ip TEXT,
  smc_host TEXT,
  smc_port INTEGER DEFAULT 8082,
  -- Rule-collection completeness (added 2026-12-30, v2.247.0). TRI-STATE:
  -- NULL = no ruleset has ever been collected, so completeness was never
  -- measured; false = the adapter collected every rule (or threw); true = the
  -- adapter collected a SHORT ruleset and said so.
  --
  -- /!\ A PARTIAL RULESET MUST NOT SUPPORT AN ABSENCE-BASED CONCLUSION. The
  -- sharpest consumer is rule-change verification, which decides a rule was
  -- REMOVED by its absence from the re-collected ruleset -- so a short pull that
  -- still stamps last_rules_collected_at turns a collection gap into a
  -- fabricated cleanup success. See lib/engines/ruleCollectionCompleteness.js.
  last_rules_partial BOOLEAN,
  last_rules_partial_reason TEXT,
  last_rules_skipped_count INTEGER,
  -- Forcepoint SMC administrative domain for this device's API client (added
  -- 2026-12-30). NULL means none was configured, which is NOT the same as
  -- "Shared Domain": the adapter falls back to that literal at login (matching
  -- Forcepoint's own client, which always sends the key) but reports the
  -- fallback on screen rather than applying it silently. An API client that
  -- belongs to a named domain and logs in to Shared Domain sees a different set
  -- of engines, or none, with nothing saying why.
  smc_domain TEXT,
  allow_self_signed_ssl BOOLEAN NOT NULL DEFAULT true,
  site TEXT,
  asset_criticality TEXT NOT NULL DEFAULT 'medium', -- 'low' | 'medium' | 'high' | 'critical'
  active BOOLEAN NOT NULL DEFAULT true,
  last_connectivity_ok BOOLEAN,
  last_connectivity_checked_at TIMESTAMPTZ,
  last_collected_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS device_versions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  version_string TEXT NOT NULL,
  version_tuple JSONB NOT NULL,
  build TEXT,
  model TEXT,
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ⛔ Added 2026-07-19, found in a follow-up bug sweep: Fortinet SSH and Palo
-- Alto SSH both successfully parse a serial number out of the device
-- (parseSystemStatus()'s `serial` field / sshParser's system-info `serial`
-- field respectively) and then getVersion()'s own return object dropped it
-- before it ever reached collectAndStore()'s INSERT — there was no column
-- to put it in anyway. `ADD COLUMN IF NOT EXISTS` (not part of the CREATE
-- TABLE above, which only applies on first creation) so this lands on an
-- already-deployed table too.
ALTER TABLE device_versions ADD COLUMN IF NOT EXISTS serial TEXT;

-- Added 2026-07-23, same class of gap as serial above: the device's own
-- reported hostname (distinct from devices.name, which is whatever the
-- operator typed when adding the device — the two can legitimately differ)
-- is already parsed by several adapters for debug/identification purposes
-- but was never carried through to getVersion()'s return object or stored
-- anywhere. Direct user request after noticing it in the [PaloAlto SSH
-- Debug] logs. See collectAndStore() (lib/adapters/index.js) and each
-- vendor's getVersion() for which transports actually populate this —
-- NULL for any vendor/transport that doesn't, same as every other
-- per-vendor-optional column here.
ALTER TABLE device_versions ADD COLUMN IF NOT EXISTS hostname TEXT;

-- Tier 1 multi-vendor support: generic management port (API vendors default to
-- 443, SSH vendors to 22, applied in the adapter when NULL). smc_port remains
-- Forcepoint-specific. ADD COLUMN IF NOT EXISTS is idempotent — safe to re-run.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS mgmt_port INTEGER;

-- ⛔ THE RUN, NOT ITS OUTPUT. Added 2026-09-09 (roadmap Tier 3 items 3/4).
-- device_cve_assessments only ever holds advisories that STILL apply --
-- matchDeviceToAdvisories() emits nothing for a non-match and
-- runMatchForAllDevices()'s reconciliation DELETE removes rows that stopped
-- applying -- so a device assessed and found CLEAN holds zero rows, exactly
-- like a device that has never been assessed at all. Every consumer
-- COALESCEd that to 0 and rendered a confident zero for both: the
-- failed-read-as-a-fact bug, one layer up in the UI.
--
-- The only thing that can tell them apart is evidence that the RUN happened,
-- which no output table can carry. This column is stamped by
-- lib/engines/versionMatcher.js inside the SAME per-device transaction as the
-- DELETE/INSERT/prioritisation, immediately before COMMIT -- so it is written
-- if and only if the match completed for that device, and a device the matcher
-- SKIPPED ('no version row - skipped', which `continue`s before the
-- transaction opens) is never stamped. NULL therefore means "no completed
-- assessment on record", never "assessed, nothing found".
--
-- ⛔ NULL on every already-deployed row until the matcher next runs, and that
-- is correct, not a migration gap: at that instant SecVault genuinely does not
-- know whether the stored assessments are current. Do NOT backfill it from
-- MAX(device_cve_assessments.assessed_at) -- that timestamp exists only for
-- devices that HAVE rows, i.e. precisely the devices that were never ambiguous,
-- and it would leave the clean-vs-never-assessed case exactly as it was while
-- looking fixed. Nullable with no DEFAULT for the same reason.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS last_cve_assessed_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_device_versions_device_id ON device_versions(device_id);
CREATE INDEX IF NOT EXISTS idx_device_versions_collected_at ON device_versions(collected_at);

CREATE TABLE IF NOT EXISTS device_credentials (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  credential_type TEXT NOT NULL, -- 'ssh' | 'rest_api' | 'smc_api' | 'snmp'
  encrypted_data TEXT NOT NULL,
  iv TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_device_credentials_device_id ON device_credentials(device_id);

-- ⛔ Added 2026-07-19, found in a follow-up bug sweep: setCredential()'s
-- DELETE+INSERT transaction is atomic for a SINGLE request, but nothing
-- ever prevented two CONCURRENT setCredential() calls for the same
-- (device_id, credential_type) — e.g. a double-submit of the credential
-- rotation form — from each independently deleting-then-inserting and
-- leaving two rows behind, with getCredential()'s `ORDER BY created_at DESC
-- LIMIT 1` silently picking one by timestamp with no DB-enforced guarantee.
-- Dedupe (keep only the newest row per pair, matching what getCredential()
-- would already have picked) BEFORE adding the constraint, so this is safe
-- to run on a production database that may have accumulated a duplicate —
-- claude_readonly/nocvault_readonly cannot read this table (correctly) so
-- this could not be verified clean ahead of time; both statements are
-- idempotent, safe to re-run on every update.
DELETE FROM device_credentials a USING device_credentials b
WHERE a.device_id = b.device_id
  AND a.credential_type = b.credential_type
  AND a.created_at < b.created_at;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'device_credentials_device_id_credential_type_key'
  ) THEN
    ALTER TABLE device_credentials
      ADD CONSTRAINT device_credentials_device_id_credential_type_key
      UNIQUE (device_id, credential_type);
  END IF;
END $$;

-- Reusable named credential bundles ("connection profiles") — save a
-- username/password/API-key/enable-password combination once under a name,
-- then apply it to any NEW device (or an existing device's credential
-- rotation) without retyping it. Modeled on ManageEngine Firewall Analyzer's
-- SSH/REST API credential profiles.
--
-- Same AES-256-GCM encryption as device_credentials (lib/credStore.js's
-- encrypt/decrypt, reused directly by lib/credentialProfiles.js — NOT its
-- device-scoped getCredential/setCredential, which don't apply here).
--
-- Deliberately NOT device- or vendor-scoped: credential_type alone (not
-- vendor) determines which devices a profile can be applied to. This is
-- safe because the plaintext PARSERS are shared across every vendor for a
-- given credential_type — lib/adapters/credentials.js's parseApiCredential
-- for 'rest_api' (fortinet/paloalto/checkpoint), lib/adapters/sshClient.js's
-- parseJsonCredential for 'ssh' (fortinet/paloalto/cisco_asa/sangfor). A
-- 'ssh' profile's optional enable_password is a Cisco-ASA-only field that
-- every other ssh vendor's parser simply never reads — the same JSON shape
-- safely serves both, exactly as it already does for a single device's own
-- stored credential (see vendorMeta.js's 'userpass_enable' shape comment).
--
-- No FK to devices/device_credentials on purpose: applying a profile COPIES
-- its plaintext into the target device's own device_credentials row at that
-- moment — it is a one-time stamp, not a live reference. Renaming, rotating,
-- or deleting a profile afterward never touches any device that already
-- used it.
--
-- `username` is a deliberately UNENCRYPTED, display-only column (never the
-- password/api_key/enable_password) so the profile list can show "which
-- login" without decrypting anything — NULL for an api-key-only profile,
-- which has no username to show.
CREATE TABLE IF NOT EXISTS credential_profiles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL UNIQUE,
  credential_type TEXT NOT NULL, -- 'ssh' | 'rest_api' | 'smc_api' | 'snmp' — same vocabulary as device_credentials
  username TEXT,
  encrypted_data TEXT NOT NULL,
  iv TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ─────────────────────────────────────────
-- CONFIG
-- ─────────────────────────────────────────

CREATE TABLE IF NOT EXISTS device_configs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  config_raw TEXT,
  config_parsed JSONB,
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_device_configs_device_id ON device_configs(device_id);
CREATE INDEX IF NOT EXISTS idx_device_configs_collected_at ON device_configs(collected_at);

-- ─────────────────────────────────────────
-- FIREWALL RULES
-- ─────────────────────────────────────────

CREATE TABLE IF NOT EXISTS firewall_rules (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  rule_name TEXT,
  rule_id_vendor TEXT,
  sequence_number INTEGER,
  enabled BOOLEAN NOT NULL DEFAULT true,
  action TEXT, -- 'allow' | 'deny' | 'drop' | 'reject' | 'block' ('block' added to this comment
    -- 2026-07-23 — lib/engines/{ruleAnalysis,configAuditor,reachabilityMatrix}.js's DENY_ACTIONS
    -- sets already treat it as a deny-family action alongside the other three; no vendor adapter's
    -- mapAction() currently emits it, but the engines accept it defensively/forward-compatibly)
  src_zones JSONB,
  dst_zones JSONB,
  src_addresses JSONB,
  dst_addresses JSONB,
  services JSONB,
  applications JSONB,
  schedule TEXT,
  expiry_date TIMESTAMPTZ,
  log_enabled BOOLEAN NOT NULL DEFAULT true,
  nat_enabled BOOLEAN NOT NULL DEFAULT false,
  comment TEXT,
  tags JSONB,
  -- ⛔ TRI-STATE, and the third state is load-bearing: a real count, 0 meaning
  -- the device genuinely reported zero hits, or NULL meaning NOT MEASURED.
  -- This was NOT NULL DEFAULT 0 until 2026-08-25, which made every vendor and
  -- transport that cannot read hit counts -- and, as it turned out, every Palo
  -- Alto, whose hit-count command had been silently rejected by PAN-OS since
  -- the day it was written -- assert "this rule has had zero hits". That is a
  -- failed read stored as an affirmative fact, and ruleAnalysis.js dutifully
  -- turned it into a fabricated `unused` finding. NULL is the honest answer
  -- and callers must render it as "--", never coerce it to 0.
  hit_count BIGINT,
  last_hit_at TIMESTAMPTZ,
  bytes_transferred BIGINT NOT NULL DEFAULT 0,
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  raw_rule JSONB,
  vdom TEXT -- NULL for every non-VDOM vendor/device. Only Fortinet populates this today (2026-07-30
    -- fix) -- lib/engines/ruleAnalysis.js's isStrictlyEarlier() treats two rules with different
    -- vdom values as never comparable, so shadow/redundant/correlation/generalization/
    -- reorder_candidate no longer false-positive across VDOMs on the same device. Added here (not
    -- just via ALTER TABLE below) for fresh installs -- see the companion ALTER for upgrades.
);
ALTER TABLE firewall_rules ADD COLUMN IF NOT EXISTS vdom TEXT;
-- hit_count became tri-state on 2026-08-25 (real count / 0 = genuinely zero /
-- NULL = not measured). Both statements are no-ops once applied, so this is
-- safe to re-run; without them an already-deployed server keeps NOT NULL
-- DEFAULT 0 and every unmeasured rule silently keeps claiming zero hits.
ALTER TABLE firewall_rules ALTER COLUMN hit_count DROP NOT NULL;
ALTER TABLE firewall_rules ALTER COLUMN hit_count DROP DEFAULT;

CREATE INDEX IF NOT EXISTS idx_firewall_rules_device_id ON firewall_rules(device_id);
CREATE INDEX IF NOT EXISTS idx_firewall_rules_device_seq ON firewall_rules(device_id, sequence_number);

-- Topology collection (added 2026-08-02, for lib/engines/topology.js's multi-hop path
-- simulation). Live-snapshot shape (DELETE+reinsert per collectAndStore run), same
-- convention as vpn_active_sessions -- no history needed, only "what is the current
-- state." Populated ONLY for adapters implementing the optional getInterfaces()/
-- getRoutingTable()/getNatRules() methods (Palo Alto + Fortinet as of this add) --
-- a device with an adapter lacking these simply has zero rows in all three tables,
-- same "missing capability, not an error" treatment as every other optional adapter
-- method (getObjects/getVpnSessionSummary/getSnmpMetrics).
CREATE TABLE IF NOT EXISTS device_interfaces (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  interface_name TEXT NOT NULL,
  ip_address TEXT, -- CIDR, e.g. "10.1.1.1/24" -- the interface's own address+mask
  zone TEXT, -- vendor zone name, if the interface has one (ties into zone_classifications)
  vdom TEXT, -- NULL except Fortinet, same convention as firewall_rules.vdom
  enabled BOOLEAN NOT NULL DEFAULT true,
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_device_interfaces_device_id ON device_interfaces(device_id);

CREATE TABLE IF NOT EXISTS device_routes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  destination_cidr TEXT NOT NULL,
  next_hop_ip TEXT, -- NULL for a directly-connected/local route
  interface_name TEXT,
  protocol TEXT, -- 'connected' | 'static' | 'ospf' | 'bgp' | ... (as reported by the device)
  metric INTEGER,
  vdom TEXT,
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_device_routes_device_id ON device_routes(device_id);

-- Real NAT translation data -- firewall_rules.nat_enabled has ALWAYS been a hardcoded
-- schema default (never vendor-derived, never included in any adapter's INSERT column
-- list) until this table. Address fields use the SAME JSONB-array-of-object-names shape
-- as firewall_rules.src_addresses/dst_addresses so lib/engines/objectResolver.js's
-- resolveAddressField()/matchesAddress() work UNCHANGED against nat_rules rows -- no new
-- address-matching logic needed for NAT.
CREATE TABLE IF NOT EXISTS nat_rules (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  sequence_number INTEGER,
  enabled BOOLEAN NOT NULL DEFAULT true,
  nat_type TEXT NOT NULL, -- 'source' | 'destination' | 'static'
  original_src_addresses JSONB,
  original_dst_addresses JSONB,
  original_services JSONB,
  translated_src_addresses JSONB,
  translated_dst_addresses JSONB,
  translated_services JSONB,
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_nat_rules_device_id ON nat_rules(device_id);

-- Structured diffs between consecutive device_configs snapshots (Phase 6).
CREATE TABLE IF NOT EXISTS config_diffs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  diff JSONB NOT NULL, -- { added: [{path,value}], removed: [{path,value}], modified: [{path,old,new}] }
  change_summary TEXT,
  detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  acknowledged_at TIMESTAMPTZ,
  acknowledged_by TEXT,
  acknowledged_note TEXT
);

-- CREATE TABLE IF NOT EXISTS is a no-op on an already-existing table, so a
-- column added to the body above never reaches a server that already has
-- this table — see the schema-migration note near audit_findings below.
ALTER TABLE config_diffs ADD COLUMN IF NOT EXISTS acknowledged_note TEXT;

CREATE INDEX IF NOT EXISTS idx_config_diffs_device_id ON config_diffs(device_id);
CREATE INDEX IF NOT EXISTS idx_config_diffs_detected_at ON config_diffs(detected_at);

-- Labeled config snapshots kept for restore/download (Phase 6).
-- 'auto' backups are only written when a config change is detected, to avoid
-- duplicating every unchanged daily pull.
CREATE TABLE IF NOT EXISTS config_backups (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  config_raw TEXT,
  label TEXT NOT NULL DEFAULT 'auto', -- 'auto' | 'manual' | 'pre-change'
  backed_up_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_config_backups_device_id ON config_backups(device_id);

-- ─────────────────────────────────────────
-- RULE ANALYSIS (Phase 5)
-- ─────────────────────────────────────────

-- Rule hygiene findings, rewritten per device on each analysis run.
-- rule_id cascades from firewall_rules, which is itself DELETE+reinserted on
-- every rule pull — findings for a device are therefore always regenerated
-- immediately after each pull (engine-worker ordering guarantees this).
CREATE TABLE IF NOT EXISTS rule_analysis_results (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  rule_id UUID NOT NULL REFERENCES firewall_rules(id) ON DELETE CASCADE,
  finding_type TEXT NOT NULL, -- 'unused' | 'shadow' | 'redundant' | 'correlation' | 'generalization' | 'any_any' | 'risky_service' | 'reorder_candidate' | 'expiring_soon' | 'log_disabled' | 'overly_permissive' | 'external_exposure'
  severity TEXT NOT NULL DEFAULT 'info', -- 'critical' | 'high' | 'medium' | 'info'
  detail TEXT,
  affected_rule_ids JSONB NOT NULL DEFAULT '[]'::jsonb, -- e.g. for shadow: the rule(s) doing the shadowing
  remediation TEXT,
  analyzed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_rar_device_id ON rule_analysis_results(device_id);
-- ⛔ FK CHILD-COLUMN INDEX. Postgres must verify no child row references a
-- parent being deleted, and firewall_rules / network_objects are BOTH fully
-- DELETE+reinserted on every collection run. Without an index on the child
-- column that verification is a full sequential scan of the child table PER
-- DELETED PARENT ROW. Measured live before adding these:
--   object_analysis_results.object_id : 1,069,719 seq scans, 5,565,449,294 tuples read
--   rule_analysis_results.rule_id     :   213,079 seq scans,   352,483,997 tuples read
-- from tables of only 5,749 and 2,198 rows. It was the dominant I/O source in
-- the database and grows with object count, so a larger fleet degrades sharply.
-- The existing device_id indexes do NOT help: the FK check is on object_id/rule_id.
CREATE INDEX IF NOT EXISTS idx_rar_rule_id ON rule_analysis_results(rule_id);
CREATE INDEX IF NOT EXISTS idx_rar_finding_type ON rule_analysis_results(finding_type);
CREATE INDEX IF NOT EXISTS idx_rar_severity ON rule_analysis_results(severity);

-- Operator-provided (never auto-inferred) zone role classification -- see
-- CLAUDE.md's "Zone Classification" section. A prior feature (the
-- Compliance page's "Network Details" card) deliberately rejected
-- AUTOMATIC zone-name pattern matching ("TFM-HQ"/"YCC"/"VRZ" aren't
-- reliably classifiable by name), but an explicit, admin-supplied mapping
-- sidesteps that exact risk since it's a fact the operator supplies, not a
-- guess this app makes. Keyed on (device_id, NORMALIZED zone name) --
-- **PER-DEVICE, not global** (changed 2026-07-22, the same day the global
-- version first shipped): a real fleet's zone names turned out to be
-- per-device/per-tunnel identifiers (VPN site names like "3bb"/"awsvpn",
-- numbered DMZ zones like "dmz1".."dmz6"), not shared role names reused
-- identically across devices the way the original design assumed -- a
-- flat global list mixing every device's zones together with no device
-- context was reported directly as unusable. Deliberately does NOT try to
-- auto-classify: a zone with no row here is simply unclassified, never
-- silently assumed to be any role -- every consumer of this table must
-- treat "no row" as "we don't know", the same tri-state-honesty discipline
-- this app already applies to CVE applicability and compliance predicate
-- evaluation.
CREATE TABLE IF NOT EXISTS zone_classifications (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  zone_name TEXT NOT NULL, -- already normalized (lowercase, trimmed) by the writer
  role TEXT NOT NULL, -- 'internal' | 'external' | 'dmz'
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (device_id, zone_name)
);

-- ⛔ idx_zone_classifications_device_id is DELIBERATELY NOT created here.
-- Found live 2026-07-22: a plain `CREATE INDEX IF NOT EXISTS ...
-- (device_id)` in this file runs as part of runSchema(), which executes
-- BEFORE lib/migrate.js's main() ever reaches
-- migrateZoneClassificationsToPerDevice() (the function that actually adds
-- the device_id column on an already-deployed server -- see that function's
-- own comment). On a server that already had this table in its ORIGINAL
-- global shape (zone_name TEXT UNIQUE, no device_id at all -- exactly the
-- state of every server that deployed this table before this fix), that
-- CREATE INDEX statement tried to index a column that did not exist yet,
-- threw a raw "column device_id does not exist" error, and aborted the
-- ENTIRE runSchema() call before ANY other schema.sql statement after it
-- could run -- not just before the real per-device migration got a chance
-- to fix this same table. A fresh install was never affected (CREATE TABLE
-- already includes device_id, so the index statement immediately after it
-- in the same batch succeeded) -- this only broke servers upgrading from
-- the original global-shape table, which in practice meant every server
-- that had deployed since this table first shipped hours earlier the same
-- day. Fixed by moving this index's creation into
-- migrateZoneClassificationsToPerDevice() itself, run AFTER that function's
-- own ALTER TABLE ADD COLUMN -- guaranteeing device_id always exists by the
-- time anything tries to index it, on a fresh install or an upgrade alike.
-- Lesson for any future column added to an EXISTING table: a companion
-- CREATE INDEX on that new column belongs in the JS migration alongside the
-- ALTER TABLE that adds it, never as a bare schema.sql statement -- schema.sql
-- statements all run in runSchema(), before any JS migration in main() has
-- a chance to prepare an upgrading server's table for them.

-- ⛔ Migrating an ALREADY-DEPLOYED server from the original global shape
-- (zone_name TEXT UNIQUE, no device_id) to the per-device shape above:
-- CREATE TABLE IF NOT EXISTS is a no-op on a server that already has this
-- table (see this file's own standing "adding a column to an existing
-- table" warning elsewhere), so a plain column addition here would never
-- reach an existing install. Handled instead as an idempotent JS migration
-- in lib/migrate.js (migrateZoneClassificationsToPerDevice) -- see that
-- function's own comment for why this needs conditional constraint
-- manipulation (DROP the old single-column UNIQUE, ADD the new composite
-- one) that plain "IF NOT EXISTS" SQL can't cleanly express, and why any
-- pre-existing global-scoped row is safely discarded rather than migrated
-- (this table shipped and was redesigned in the same session, before any
-- real classification work existed on any deployed server).

-- Object catalog collection (address/service objects + groups), added
-- alongside the "Unused Objects"/"Duplicate Objects" analysis feature --
-- see CLAUDE.md's "Network Object Catalog" section. Distinct from
-- firewall_rules.src_addresses/dst_addresses/services, which store whatever
-- VALUE a rule references (usually the object's NAME, sometimes a literal
-- inline value with no backing object at all) -- this table stores the
-- object DEFINITIONS themselves: what named objects exist on the device,
-- and what they resolve to / contain. Optional per-adapter collection (see
-- FirewallAdapter's optional getObjects() -- lib/adapters/index.js) --
-- unlike firewall_rules, a vendor with no getObjects() implementation simply
-- has zero rows here, not an error.
--
-- Same DELETE+reinsert-per-device-per-pull lifecycle as firewall_rules --
-- object_id in object_analysis_results is therefore only ever valid
-- alongside the SAME pull's firewall_rules/rule_analysis_results, exactly
-- like rule_analysis_results.rule_id already is.
CREATE TABLE IF NOT EXISTS network_objects (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  object_type TEXT NOT NULL, -- 'address' | 'address_group' | 'service' | 'service_group'
  name TEXT NOT NULL,
  value TEXT, -- leaf address/service objects only: literal value (CIDR/range/fqdn, or protocol/port string) -- NULL for groups
  members JSONB, -- address_group/service_group only: JSON array of member name strings -- NULL for leaf objects
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_network_objects_device_id ON network_objects(device_id);
CREATE INDEX IF NOT EXISTS idx_network_objects_type ON network_objects(object_type);

-- Findings from lib/engines/objectUsage.js's analyzeObjectUsage() -- mirrors
-- rule_analysis_results' own shape/lifecycle exactly (DELETE+reinsert per
-- device after every successful object collection).
CREATE TABLE IF NOT EXISTS object_analysis_results (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  object_id UUID NOT NULL REFERENCES network_objects(id) ON DELETE CASCADE,
  finding_type TEXT NOT NULL, -- 'unused' | 'duplicate'
  detail TEXT,
  related_object_ids JSONB NOT NULL DEFAULT '[]'::jsonb, -- 'duplicate': the other object id(s) sharing the same value
  analyzed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_oar_device_id ON object_analysis_results(device_id);
CREATE INDEX IF NOT EXISTS idx_oar_object_id ON object_analysis_results(object_id);
CREATE INDEX IF NOT EXISTS idx_oar_finding_type ON object_analysis_results(finding_type);

-- Operator acknowledge/dismiss tracking for Phase 5 rule-hygiene findings
-- (Rule Analysis Dashboard Phase 2 -- Cleanup/Optimization/Reorder tabs).
--
-- Deliberately NOT keyed on rule_analysis_results.id or firewall_rules.id:
-- BOTH are fully DELETE+reinserted on every pull (rule_analysis_results on
-- every analysis run, firewall_rules on every collect -- see
-- lib/adapters/index.js's collectAndStore, which runs on a 24h schedule), so
-- either UUID would be a brand-new random value after the very next
-- scheduled collect. An acknowledgement keyed that way would silently vanish
-- on the next pull, defeating the entire point of a table meant to survive
-- across pulls. Keyed instead on rule_id_vendor, the vendor-native rule
-- identifier (firewall_rules.rule_id_vendor -- e.g. the PAN-OS rule name, the
-- Fortinet policy ID) which stays stable across recollects as long as the
-- rule itself isn't renamed/recreated on the device. rule_id_vendor is
-- nullable on firewall_rules for a handful of already-degraded/unparseable
-- rule shapes across adapters -- acknowledgement is simply unavailable for
-- those rows (the UI omits the control rather than accepting an ambiguous
-- NULL-keyed row, since Postgres UNIQUE treats multiple NULLs as distinct).
CREATE TABLE IF NOT EXISTS finding_acknowledgements (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  rule_id_vendor TEXT NOT NULL,
  finding_type TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new', -- 'new' | 'acknowledged' | 'dismissed' | 'actioned'
  note TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (device_id, rule_id_vendor, finding_type)
);

CREATE INDEX IF NOT EXISTS idx_fa_device_id ON finding_acknowledgements(device_id);

-- ── The work queue's ownership layer (roadmap 89e) ────────────────────────
--
-- ⛔ THE QUEUE ITSELF HAS NO TABLE AND MUST NOT GAIN ONE. Every item on /work
-- is computed at READ TIME from facts other engines already collected,
-- because a stored to-do list goes stale against the data it indexes and
-- people then WORK the stale list. This table stores only what SecVault
-- cannot derive: who owns an item, when they said it is due, and whether
-- they have deliberately parked it. No title, no severity, no band, no
-- count -- every one of those is re-derived on every render, and a stored
-- copy would be a second opinion free to drift from the engine.
--
-- ⛔ `item_key` IS THE QUEUE ITEM'S OWN STABLE KEY ('cve:CVE-2024-1234',
-- 'licence:<device uuid>', 'coverage-stale:<device uuid>'), and it is ALREADY
-- load-bearing elsewhere: notification_dispatch_log.natural_key for the
-- `work_act_now` alert type is literally 'work:' + this same string. So a
-- source that changes how it builds a key silently orphans BOTH the
-- ownership row here AND the outbound alert's dedup identity, which would
-- resolve a live alert as fixed and immediately re-raise it. That is why
-- roadmap 89e's root-cause GROUPING half -- which merges ten licence rows
-- into one item and therefore changes keys -- was deliberately NOT shipped
-- in the same commit as this table. When it is, it needs a key migration
-- here and in notification_dispatch_log together.
--
-- ⛔ NO FOREIGN KEY TO devices, BY CONSTRUCTION. An item may span the whole
-- fleet ('cve:...' names no device at all, per the queue's one-device-or-none
-- rule), so there is no single device to reference. An orphaned row -- one
-- whose item no longer appears because the work was actually done -- is
-- harmless and is never joined to anything: loadWorkItemState() reads only
-- the keys the current queue holds.
--
-- ⛔ `owner` IS TEXT AND DELIBERATELY NOT AN FK TO users(id). An FK cannot
-- name an LDAP or Entra account, because neither has a `users` row -- which
-- is exactly the defect lib/deviceScope.js records for user_device_scopes,
-- where the FK meant a directory account "could not have been restricted
-- even deliberately". A directory-authenticated install is the common case
-- for this product, and an FK here would make assignment unusable on one.
-- The cost is accepted and named: nothing validates that an owner exists,
-- and deleting a user does not clear their assignments.
--
-- ⛔ NEITHER COLUMN MAY MOVE A BAND, A SCORE OR AN ALERT. An overdue due date
-- does NOT promote an item into `act_now`: that band is a claim about
-- EVIDENCE, and a date somebody typed is not evidence about a firewall. Same
-- contract compliance_exceptions carries ("an exception may never move a
-- score"), for the same reason -- a number people can manage stops being a
-- fact they act on. tests/workOwnership.test.js pins it.
--
-- ⛔ A SNOOZE NEVER REMOVES AN ITEM FROM THE QUEUE, THE BAND COUNTS OR THE
-- OUTBOUND ALERTING. It sorts the row down and tints it, and that is all.
-- Hiding it would make a filter into an all-clear on the one screen whose
-- job is to say what is outstanding, and -- worse -- a key missing from
-- gatherWorkQueue()'s output makes the dispatcher's reconcile step read it
-- as RESOLVED, clearing a real security alert and re-raising it on wake.
-- The ownership layer is applied by the PAGE, never inside gatherWorkQueue,
-- so the dispatcher structurally cannot see it.
CREATE TABLE IF NOT EXISTS work_item_state (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  item_key TEXT NOT NULL UNIQUE,
  owner TEXT,
  -- ⛔ DATE, not TIMESTAMPTZ: a due date is a calendar day, and "due at
  -- midnight in whose zone" is a question nobody asked. Read it back ONLY
  -- through complianceTrend.js's exported isoDay() -- CLAUDE.md records that
  -- pg parses a DATE into a JS Date at LOCAL midnight, so toISOString() on
  -- this deployment (UTC+7) hands back the PREVIOUS day, and that it already
  -- mislabelled all 100 compliance snapshots once. A third hand-rolled
  -- reader is forbidden.
  due_on DATE,
  snooze_until DATE,
  snooze_reason TEXT,
  assigned_by TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- ⛔ A SNOOZE WITHOUT A REASON IS HOW A QUEUE ROTS -- six months later
  -- nobody can say why the item is parked, so nobody dares un-park it. The
  -- NULL test comes FIRST and explicitly: `length(btrim(NULL)) > 0` is NULL,
  -- and a CHECK is SATISFIED by NULL, which is the same trap
  -- custom_reports' `array_length('{}',1) >= 1` already records.
  CONSTRAINT work_item_state_snooze_needs_reason
    CHECK (snooze_until IS NULL
           OR (snooze_reason IS NOT NULL AND length(btrim(snooze_reason)) > 0))
);

-- Owner is the one column a fleet-wide question is asked of ("what is mine?").
CREATE INDEX IF NOT EXISTS idx_wis_owner ON work_item_state(owner);

-- Phase 7: Compliance engine. Curated check library (audit_checks) + per-device
-- results (audit_findings), reusing lib/engines/applicability.js's predicate
-- evaluator (predicate_config is the SAME shape as advisory_conditions.predicate_config
-- -- config_key_exists/config_value_equals/config_value_matches/feature_enabled/
-- port_exposed/admin_access_from_zone -- evaluated against device_configs.config_parsed).
--
-- `standards` is a TEXT[], not a single TEXT column, even though the compliance
-- spec otherwise describes one check having one "standard" -- because the same
-- spec's own mapping table ("logging checks -> PCI_DSS, ISO_27001", "access
-- control checks -> PCI_DSS, CIS_V8, ISO_27001, NIST") requires ONE check to
-- score against MULTIPLE standards simultaneously (a single "admin access not
-- from WAN" check must count toward CIS_V8 AND ISO_27001 AND PCI_DSS AND NIST's
-- separate pass/fail percentages). A single-value column cannot represent that
-- many-to-many relationship; a plain array avoids a join table for what is
-- small, rarely-changing curated data (same tradeoff this schema already makes
-- for affected_version_ranges/fixed_in_versions as JSONB rather than child
-- tables).
CREATE TABLE IF NOT EXISTS audit_checks (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  check_id TEXT NOT NULL UNIQUE, -- stable slug, e.g. 'fortinet-ssl-vpn-not-internet-exposed'
  name TEXT NOT NULL,
  description TEXT,
  standards TEXT[] NOT NULL, -- subset of 'PCI_DSS' | 'ISO_27001' | 'CIS_V8' | 'NIST' | 'SANS' | 'CUSTOM'
  vendor TEXT, -- NULL = applies to all vendors; else a specific devices.vendor slug
  severity TEXT NOT NULL DEFAULT 'medium', -- 'critical' | 'high' | 'medium' | 'low' | 'info'
  predicate_config JSONB NOT NULL, -- {predicate_type, ...} -- same evaluator as advisory_conditions
  -- predicate_type: 'rule_scan' is a SECOND, distinct kind of check (added
  -- alongside the rule-evidence drill-down UI), evaluated by
  -- lib/engines/configAuditor.js directly against rule_analysis_results
  -- (NOT applicability.js's evaluatePredicate(), which only ever sees
  -- device_configs.config_parsed and has no concept of "for every rule").
  -- Its predicate_config shape is {predicate_type: 'rule_scan', finding_types:
  -- [...]} -- no pass_when, since every rule_scan check's polarity is fixed
  -- ("zero matching rules" always means pass): vendor:null, since
  -- firewall_rules/rule_analysis_results are already vendor-normalized.
  remediation_guidance TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_checks_vendor ON audit_checks(vendor);
CREATE INDEX IF NOT EXISTS idx_audit_checks_standards ON audit_checks USING GIN(standards);

-- Unlike rule_analysis_results/firewall_rules, audit_checks is curated library
-- data seeded once (lib/auditChecksSeed.js) and only changes when a human adds
-- a check -- it is NOT rewritten per device per pull. A stable UUID FK is
-- therefore safe here (contrast finding_acknowledgements' deliberate natural-key
-- design, which exists specifically because ITS parent rows churn every pull).
--
-- audit_findings itself DOES follow the rule_analysis_results lifecycle: DELETE
-- + reinsert per device on every compliance run (scheduled, after every config
-- pull; or on-demand). No ack/dismiss table for findings -- out of scope here,
-- unlike Phase 5's findings; add one later the same way finding_acknowledgements
-- was added if operators need it.
CREATE TABLE IF NOT EXISTS audit_findings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  check_id UUID NOT NULL REFERENCES audit_checks(id) ON DELETE CASCADE,
  status TEXT NOT NULL, -- 'pass' | 'fail' | 'warning' | 'na'
  detail TEXT,
  -- Rule-level evidence for predicate_type: 'rule_scan' checks (added
  -- alongside the rule-evidence drill-down UI) -- the firewall_rules.id
  -- values that caused a 'fail'. NULL for every config-predicate check (the
  -- original kind, evaluated against device_configs.config_parsed, which has
  -- no single-rule evidence to point at) and for a rule_scan check that
  -- passed (nothing to show). Deliberately NOT a FK array (Postgres has no
  -- native FK-on-array-element) -- firewall_rules is fully DELETE+reinserted
  -- on every pull, so a stale id here simply resolves to zero rows on the
  -- next JOIN rather than violating a constraint; audit_findings itself is
  -- also fully DELETE+reinserted on every compliance run, so staleness here
  -- never outlives the next run either way.
  matched_rule_ids UUID[],
  detected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ⛔ BUG FIXED 2026-07-18, found live in production the same day it shipped:
-- audit_findings already existed on any server that had previously run the
-- Phase 7 compliance rollout, so the matched_rule_ids column added to the
-- CREATE TABLE IF NOT EXISTS body above was a NO-OP there — CREATE TABLE IF
-- NOT EXISTS does not add columns to an existing table, it only guards table
-- CREATION. The compliance fleet page (which never selects this column)
-- kept working, masking the gap; the per-device compliance page crashed with
-- a raw "column af.matched_rule_ids does not exist" Postgres error on every
-- click, on every already-deployed server, until this ran. Same class of
-- bug the device_versions.serial fix already documents (see that ALTER
-- TABLE below) — any column added to an ALREADY-SHIPPED table needs its own
-- explicit ALTER TABLE ADD COLUMN IF NOT EXISTS, never just a CREATE TABLE
-- IF NOT EXISTS edit, no matter how new the column looks in a diff. Safe to
-- re-run unconditionally: a no-op on a fresh install (the column already
-- exists from the CREATE TABLE above) and a real fix on every existing one.
ALTER TABLE audit_findings ADD COLUMN IF NOT EXISTS matched_rule_ids UUID[];

CREATE INDEX IF NOT EXISTS idx_audit_findings_device_id ON audit_findings(device_id);
CREATE INDEX IF NOT EXISTS idx_audit_findings_check_id ON audit_findings(check_id);
CREATE INDEX IF NOT EXISTS idx_audit_findings_status ON audit_findings(status);

-- ── compliance_exceptions ──────────────────────────────────────────────────
--
-- An operator's recorded decision that a FAILING check is accepted on this
-- device, with a compensating control and an owner. Every real audit
-- conversation is "yes, and here is why that is mitigated", and without
-- somewhere to put that answer a 51% score is un-actionable and people stop
-- opening the page -- the same dynamic that got `new_finding` pulled from the
-- Alerts feed in July 2026.
--
-- KEYED ON (device_id, check_slug), NEVER ON audit_findings.id. Findings are
-- DELETE+reinserted on every compliance run, so an exception pointing at a
-- finding row would be orphaned within hours. `check_slug` is audit_checks'
-- STABLE TEXT id (e.g. rule-no-any-any-allow), not audit_checks.id -- the seed
-- upserts that table and a re-seed may hand a check a new UUID, while the slug
-- is the durable identity. Same lesson as finding_acknowledgements.rule_id_vendor,
-- which routes through firewall_rules for exactly this reason.
--
-- IT DOES NOT CHANGE A FINDING'S STATUS, AND THE HEADLINE SCORE IS COMPUTED
-- WITHOUT IT. A failing check with an accepted exception is still a FAIL: the
-- firewall is still configured that way, and letting a label somebody typed
-- move a measurement is how a compliance score becomes a number people manage
-- instead of a fact they act on. The UI and the PDF show the accepted count
-- BESIDE the score, and may show a second with-exceptions figure, but never in
-- place of the first.
--
-- expires_at IS NOT NULL, DELIBERATELY. An exception with no expiry is a
-- permanent silent pass, which is the whole failure mode this table exists to
-- avoid. An expired row stops counting as accepted the moment it lapses, with
-- no job required -- expiry is evaluated at READ time against now(), the same
-- way lib/engines/deviceHealth.js derives staleness.
CREATE TABLE IF NOT EXISTS compliance_exceptions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  -- audit_checks.check_id (the text slug), NOT audit_checks.id. No FK on
  -- purpose: a check removed from the seed library leaves a harmless orphan
  -- that resolves to zero rows on the next join, which is preferable to a
  -- cascade silently deleting an operator's recorded decision.
  check_slug TEXT NOT NULL,
  reason TEXT NOT NULL,
  compensating_control TEXT,
  accepted_by TEXT NOT NULL,
  accepted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  revoked_by TEXT
);

-- ONE LIVE EXCEPTION PER (device, check), enforced by the database -- but a
-- PARTIAL index, so revoking one and recording a new one keeps the history
-- rather than overwriting the audit trail.
CREATE UNIQUE INDEX IF NOT EXISTS uq_compliance_exceptions_live
  ON compliance_exceptions (device_id, check_slug) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_compliance_exceptions_device
  ON compliance_exceptions (device_id);
CREATE INDEX IF NOT EXISTS idx_compliance_exceptions_expiry
  ON compliance_exceptions (expires_at) WHERE revoked_at IS NULL;

-- Rule Analysis Dashboard Phase 4: risk-score trend + operator audit trail.

-- One row per completed rule-analysis run (both scheduled collects and manual
-- "Run Analysis" clicks -- both paths go through runAnalysisForDevice(), which
-- is the single place this is snapshotted). score/band are stored together
-- (computed once from lib/engines/riskScore.js's computeRiskScore()) rather
-- than storing score alone and re-deriving band on read.
CREATE TABLE IF NOT EXISTS device_risk_history (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  score INTEGER NOT NULL,
  band TEXT NOT NULL, -- 'low' | 'medium' | 'high' | 'critical'
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_drh_device_id ON device_risk_history(device_id);
CREATE INDEX IF NOT EXISTS idx_drh_recorded_at ON device_risk_history(recorded_at);

-- Fleet-wide dashboard trend snapshots (added 2026-07-18) -- one row per day,
-- feeding the main Dashboard's day-over-day CVE-severity deltas/sparklines
-- and month-over-month compliance-score trend. Deliberately ONE wide table
-- rather than two (a CVE-severity table + a compliance-score table): both
-- are fleet-wide, both are taken once a day by the SAME new engine-worker
-- job (lib/engines/dashboardSnapshot.js), and there is no case where a
-- caller wants one without the other -- splitting them would just mean two
-- queries joined on the same snapshot_date instead of one.
--
-- snapshot_date is a DATE (not TIMESTAMPTZ) with a UNIQUE constraint so the
-- daily job is naturally idempotent: ON CONFLICT (snapshot_date) DO UPDATE
-- means re-running the job the same day (e.g. after a manual trigger, or a
-- retry) overwrites that day's row with fresher counts instead of creating
-- a duplicate -- a "snapshot" should reflect the LATEST state as of that
-- calendar day, not the first time the job happened to run.
CREATE TABLE IF NOT EXISTS fleet_dashboard_snapshots (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  snapshot_date DATE NOT NULL UNIQUE,
  cve_critical INTEGER NOT NULL DEFAULT 0,
  cve_high INTEGER NOT NULL DEFAULT 0,
  cve_medium INTEGER NOT NULL DEFAULT 0,
  cve_low INTEGER NOT NULL DEFAULT 0,
  compliance_overall_score INTEGER, -- nullable -- null when nothing is measurable yet, never 0 (see scorePctFromCounts's own null-vs-0 distinction elsewhere in this app)
  compliance_by_standard JSONB NOT NULL DEFAULT '{}'::jsonb, -- {STANDARD_KEY: scorePct|null, ...} -- JSONB rather than one column per standard so adding/removing a standard (e.g. the SANS addition) never needs a schema change here
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_fds_snapshot_date ON fleet_dashboard_snapshots(snapshot_date);

-- Fleet reachability history (added 2026-08-05, v2.54.0). Until now the only
-- reachability signal was devices.last_connectivity_ok -- a SINGLE current
-- value overwritten in place, and written ONLY by the manual "Test
-- connectivity" button, so it could be weeks stale and had no history at all.
--
-- ⛔ No new device load: nothing here opens a connection of its own. Rows are
-- written from work that ALREADY talks to the device and therefore already
-- knows whether it answered -- the manual test, the scheduled collect, and the
-- device metric poll. `source` records which, because their cadences differ
-- wildly (metrics every SNMP_POLL_INTERVAL_MINUTES, collect every
-- CONFIG_PULL_INTERVAL_HOURS, test only when a human clicks) and a chart that
-- mixed them without saying so would imply uniform sampling that does not
-- exist.
--
-- Retention: the existing daily [snapshot-retention] job trims this with the
-- same SNMP_VPN_RETENTION_DAYS window as the other snapshot tables.
CREATE TABLE IF NOT EXISTS device_connectivity_history (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  reachable BOOLEAN NOT NULL,
  latency_ms INTEGER, -- NULL when the caller has no timing (collect/metrics paths)
  source TEXT NOT NULL, -- 'test' | 'collect' | 'metrics'
  message TEXT, -- failure detail, NULL on success
  -- ⛔ THE CLASSIFIED FAILURE, AND NULL MEANS *NOT CLASSIFIED*, NEVER 'unknown'.
  -- Added v2.244.26. Every row written before it is NULL, and on production
  -- 2026-12-29 that was 33,801 failure rows for two firewalls alone, reaching
  -- back to 2026-08-07 (this table has no retention job). A reader MUST NOT
  -- treat those as unclassifiable: they are unclassifiED, which is a different
  -- fact and the one this column's absence used to hide.
  -- Values come from lib/adapters/sshErrorClass.js CLASSES; deliberately NO
  -- CHECK constraint, because a vendor-specific class added later must not
  -- require a migration on a live table, and an unrecognised value is handled
  -- by the reader (it is reported, never read as a success).
  error_class TEXT,
  -- ⛔ TRI-STATE, AND THE NULL IS THE POINT. ssh2's readyTimeout is armed
  -- BEFORE sock.connect (verified in the vendored client.js:1130-1131), so it
  -- spans connect + banner + kex + auth as one window and genuinely cannot say
  -- whether TCP connected. A firewall DROPPING a SYN and a reachable firewall
  -- with a wedged sshd produce the identical error. NULL = could not be
  -- determined; it must never be rendered as false.
  tcp_connected BOOLEAN,
  checked_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Companion ALTERs: CREATE TABLE IF NOT EXISTS guards CREATION ONLY, so an
-- already-deployed server keeps the old shape without these.
ALTER TABLE device_connectivity_history ADD COLUMN IF NOT EXISTS error_class TEXT;
ALTER TABLE device_connectivity_history ADD COLUMN IF NOT EXISTS tcp_connected BOOLEAN;

CREATE INDEX IF NOT EXISTS idx_dch_device_time ON device_connectivity_history(device_id, checked_at DESC);
CREATE INDEX IF NOT EXISTS idx_dch_checked_at ON device_connectivity_history(checked_at);

-- Headline-tile history, added 2026-08-05 (v2.53.0) so the dashboard's stat
-- cards can show a real "vs yesterday" delta instead of a decorative arrow.
-- ⛔ CREATE TABLE IF NOT EXISTS above guards CREATION ONLY — every already
-- deployed server keeps the old column set unless these ALTERs run (CLAUDE.md,
-- Database rules). All nullable with NO default: a snapshot taken before this
-- shipped genuinely does not know these values, and a 0 default would render
-- as a confident "0 devices yesterday" and produce a garbage delta. The UI
-- shows no delta at all when the prior day's value is NULL.
ALTER TABLE fleet_dashboard_snapshots ADD COLUMN IF NOT EXISTS device_count INTEGER;
ALTER TABLE fleet_dashboard_snapshots ADD COLUMN IF NOT EXISTS devices_online INTEGER;
ALTER TABLE fleet_dashboard_snapshots ADD COLUMN IF NOT EXISTS rules_total INTEGER;
ALTER TABLE fleet_dashboard_snapshots ADD COLUMN IF NOT EXISTS rules_enabled INTEGER;
ALTER TABLE fleet_dashboard_snapshots ADD COLUMN IF NOT EXISTS patch_now_count INTEGER;
ALTER TABLE fleet_dashboard_snapshots ADD COLUMN IF NOT EXISTS high_risk_count INTEGER;
-- Fleet Security Score (lib/engines/securityScore.js). Nullable because the
-- score itself is nullable when nothing is measurable — never 0.
ALTER TABLE fleet_dashboard_snapshots ADD COLUMN IF NOT EXISTS security_score INTEGER;


-- VPN active-session count snapshots (added 2026-07-19). A coarse,
-- polling-based substitute for real VPN usage telemetry (the "how many
-- concurrent VPN users over time" question genuinely needs syslog ingestion
-- -- see CLAUDE.md's Phase 8 notes -- this is a bounded, no-log-ingestion-
-- required approximation: periodically ask the device how many VPN sessions
-- are active RIGHT NOW, timestamp it, done). Only vendors whose adapter
-- implements getVpnSessionSummary() are ever polled -- see
-- services/engine-worker.js's runVpnSessionPoll(). A row is only ever
-- inserted on a SUCCESSFUL poll (a failed/unsupported poll writes nothing,
-- same "don't record a confident-looking zero for a failure" discipline as
-- everywhere else in this app) so active_session_count is NOT NULL.
-- `raw` keeps the adapter's raw parsed response for future debugging /
-- extending which fields get surfaced, without a schema change.
--
-- Retention: services/engine-worker.js's daily [snapshot-retention] job (added
-- 2026-07-30) deletes rows older than SNMP_VPN_RETENTION_DAYS (default 180d) --
-- see getSnapshotRetentionDays()/runSnapshotRetentionJob() there. Shared with
-- snmp_metric_snapshots below, same job.
CREATE TABLE IF NOT EXISTS vpn_session_snapshots (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  active_session_count INTEGER NOT NULL,
  raw JSONB,
  sampled_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_vss_device_id ON vpn_session_snapshots(device_id);
CREATE INDEX IF NOT EXISTS idx_vss_sampled_at ON vpn_session_snapshots(sampled_at);

-- VPN active-session DETAIL (added 2026-07-31) — a LIVE snapshot of the users
-- currently connected to a device's remote-access VPN, one row per connected
-- user, replaced wholesale each poll (DELETE+reinsert, so only the CURRENT
-- set is ever stored — no history table, no retention job). This is the
-- per-user detail the management-plane commands SecVault ALREADY runs return
-- but that used to be discarded down to just the header count in
-- vpn_session_snapshots above: Palo Alto `show global-protect-gateway
-- current-user`, Fortinet `get vpn ssl monitor`, Cisco ASA `show
-- vpn-sessiondb`. NOT syslog-derived (that's still Phase 8) — this is what a
-- live device query can answer without any log ingestion. Only a SUCCESSFUL
-- poll writes (a failed pull leaves the last snapshot intact — see
-- services/engine-worker.js's runVpnSessionPollJob()); an empty result set
-- from a successful poll legitimately clears the table (nobody connected).
-- `login_time` is TEXT (the device's own raw string — parsing every vendor's
-- timestamp/tz format to timestamptz is fragile and unnecessary for display);
-- `duration_seconds`/`bytes_*` are the reliable numeric fields when a vendor
-- provides them, NULL otherwise (not every vendor reports all of them).
CREATE TABLE IF NOT EXISTS vpn_active_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  username TEXT,
  tunnel_type TEXT,
  source_ip TEXT,
  assigned_ip TEXT,
  login_time TEXT,
  duration_seconds BIGINT,
  bytes_in BIGINT,
  bytes_out BIGINT,
  client TEXT,
  gateway TEXT,
  raw JSONB,
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_vas_device_id ON vpn_active_sessions(device_id);

-- IPSec site-to-site TUNNEL status (added 2026-07-31) — a LIVE snapshot of the
-- device's configured/active IPSec VPN tunnels (one row per tunnel), replaced
-- wholesale each poll (DELETE+reinsert, no history, no retention), same live-
-- snapshot semantics as vpn_active_sessions above. Populated from a NEW
-- optional adapter method getVpnTunnels() (distinct from getVpnSessionSummary):
-- Palo Alto `show vpn ipsec-sa`, Fortinet `diagnose vpn tunnel list`, Cisco ASA
-- `show vpn-sessiondb l2l`. NOT syslog. Only a SUCCESSFUL poll writes; an empty
-- result legitimately clears the device's tunnels (none configured/up). `status`
-- is a normalized 'up'/'down' where derivable, else the device's raw string.
CREATE TABLE IF NOT EXISTS vpn_ipsec_tunnels (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  name TEXT,
  peer TEXT,
  status TEXT,
  ike_version TEXT,
  bytes_in BIGINT,
  bytes_out BIGINT,
  raw JSONB,
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_vit_device_id ON vpn_ipsec_tunnels(device_id);

-- SNMP monitoring (Phase 1 -- added 2026-07-21). Cisco ASA, Fortinet, Palo
-- Alto, Forcepoint, Sangfor (generic-only) -- see CLAUDE.md's "SNMP
-- Monitoring" section for the full per-vendor feasibility/confidence
-- writeup and the Forcepoint direct-to-engine exception snmp_host exists
-- for.
--
-- Credentials: a device's SNMP community/v3 auth lives in device_credentials
-- under credential_type = 'snmp' (lib/credStore.js), the same encrypted-
-- column pattern as ssh/rest_api/smc_api -- entirely separate from the
-- device's management-plane credential, since SNMP is read-only monitoring
-- and is never used for rule/config collection.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS snmp_enabled BOOLEAN NOT NULL DEFAULT false;
-- snmp_host: NULL means "poll the device over its own mgmt_ip" -- the normal
-- case for Fortinet/Palo Alto/Cisco ASA, all already reached via mgmt_ip.
-- Forcepoint is the deliberate, documented exception: CLAUDE.md's SMC-only
-- rule means devices.smc_host is the SMC's address, never an engine's -- an
-- operator MUST set snmp_host to the individual NGFW engine's own IP for
-- SNMP polling to reach the right box (SNMP-only exception to the SMC-only
-- rule; SSH/config/rules collection still goes exclusively through the SMC
-- REST API, unchanged).
ALTER TABLE devices ADD COLUMN IF NOT EXISTS snmp_host TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS snmp_port INTEGER NOT NULL DEFAULT 161;

-- Polled SNMP metric snapshots -- same lifecycle/rationale as
-- vpn_session_snapshots above: only vendors whose adapter implements the
-- OPTIONAL getSnmpMetrics() are ever polled (services/engine-worker.js's
-- snmp-poll job), only a SUCCESSFUL poll inserts a row (no confident-looking
-- zero on a failed/timed-out poll). Retention: same daily [snapshot-retention]
-- job as vpn_session_snapshots above (SNMP_VPN_RETENTION_DAYS, default 180d).
-- Per-metric columns are NULLABLE (unlike vpn's NOT NULL
-- active_session_count) because not every vendor/OID set yields every
-- metric -- a poll that got CPU but not session count should still record
-- what it did get rather than discard the whole snapshot.
CREATE TABLE IF NOT EXISTS snmp_metric_snapshots (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  cpu_percent NUMERIC(5, 2),
  memory_percent NUMERIC(5, 2),
  session_count INTEGER,
  uptime_seconds BIGINT,
  raw JSONB,
  sampled_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_sms_device_id ON snmp_metric_snapshots(device_id);
CREATE INDEX IF NOT EXISTS idx_sms_sampled_at ON snmp_metric_snapshots(sampled_at);

-- ⛔ THESE ALTERs MUST FOLLOW THE CREATE TABLE ABOVE. They sat ~140 lines
-- EARLIER until 2026-09-24, next to the prose that explains them, and that
-- could not be installed: `ADD COLUMN IF NOT EXISTS` tolerates a missing
-- COLUMN, never a missing TABLE, so on an empty database this aborted the
-- whole migration with
--     relation "snmp_metric_snapshots" does not exist   (SQLSTATE 42P01)
-- Invisible on every deployed server, where the table already existed.
-- Provenance for each metric sample (added 2026-08-05, v2.55.0). Until now the
-- UI decided whether a reading was low-confidence from a HARDCODED vendor list
-- (LOW_CONFIDENCE_VENDORS in the SNMP page), which was wrong the moment a
-- vendor gained a better source: Palo Alto's getPerformanceMetrics() reads the
-- management transport and is NOT low-confidence, but the vendor was on the
-- list, so every reading was captioned as unreliable regardless of where it
-- came from. The adapter already returns both facts per sample -- store them.
-- ⛔ CREATE TABLE IF NOT EXISTS above guards CREATION ONLY.
-- Nullable, no default: a row written before this shipped genuinely does not
-- know its own provenance, and defaulting to either value would assert
-- something untrue about historical samples.
ALTER TABLE snmp_metric_snapshots ADD COLUMN IF NOT EXISTS source TEXT; -- 'metrics' (mgmt transport) | 'snmp'
ALTER TABLE snmp_metric_snapshots ADD COLUMN IF NOT EXISTS low_confidence BOOLEAN;

-- Operator-action audit trail (NOT a general app log -- scheduled/background
-- jobs already have C:\Apps\SecVault\logs\engine.log for that). Populated
-- only at HTTP route call-sites representing a meaningful in-app action
-- (run-analysis, acknowledge-finding, acknowledge-config-diff), via
-- lib/activityLog.js. device_id is nullable: every call-site today is
-- device-scoped, but a future non-device action (e.g. a settings change)
-- should not be forced to fabricate one.
CREATE TABLE IF NOT EXISTS activity_log (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  actor TEXT NOT NULL DEFAULT 'unknown',
  action TEXT NOT NULL,
  device_id UUID REFERENCES devices(id) ON DELETE CASCADE,
  detail TEXT,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_al_device_id ON activity_log(device_id);
CREATE INDEX IF NOT EXISTS idx_al_occurred_at ON activity_log(occurred_at);

-- ─────────────────────────────────────────
-- CVE / ADVISORY
-- ─────────────────────────────────────────

CREATE TABLE IF NOT EXISTS advisories (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  cve_id TEXT NOT NULL UNIQUE,
  vendor TEXT NOT NULL,
  title TEXT,
  description TEXT,
  cvss_score NUMERIC(3, 1),
  cvss_vector TEXT,
  kev_listed BOOLEAN NOT NULL DEFAULT false,
  kev_date TIMESTAMPTZ,
  published_at TIMESTAMPTZ,
  affected_version_ranges JSONB NOT NULL DEFAULT '[]'::jsonb,
  -- ⛔ WHY AN EMPTY affected_version_ranges IS AMBIGUOUS, and this column
  -- resolves it. versionMatcher's `if (!versionAffected) continue;` cannot
  -- tell "the source declared no affected version" from "we could not
  -- extract the ranges at all" — so a failed extraction was stored, and
  -- later read, as an affirmative "this device is not affected".
  --   matched        ranges were extracted (or the source genuinely
  --                  declared none) — an empty list here is an ANSWER
  --   other_product  the record is about a different product; correctly
  --                  not applicable to this vendor's devices
  --   unmatchable    the record DECLARES affected versions but none could
  --                  be extracted — an empty list here is a FAILED READ
  --                  and must never be scored as "not affected"
  --   NULL           ingested before this column existed and not yet
  --                  reclassified
  matchability TEXT,
  fixed_in_versions JSONB NOT NULL DEFAULT '[]'::jsonb,
  advisory_url TEXT,
  raw_data JSONB,
  -- CWE weakness ids (e.g. 'CWE-78') and a derived coarse category, added
  -- for the Dashboard's "Risk by Category" widget — see
  -- lib/engines/vulnerabilityCategory.js. Nullable: populated at ingestion
  -- going forward, backfilled once from each row's own already-stored
  -- raw_data for advisories ingested before this existed (see
  -- lib/migrate.js's backfillVulnerabilityCategories()) — no new feed
  -- fetch required, the source data was already being stored, just not
  -- parsed for this.
  cwe_ids TEXT[],
  vulnerability_category TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ⛔ Per CLAUDE.md's own documented trap (see the audit_findings.matched_rule_ids
-- incident): CREATE TABLE IF NOT EXISTS above is a no-op on a server that
-- already has this table, so these two columns need their own explicit
-- ALTER TABLE to actually reach an already-deployed database.
ALTER TABLE advisories ADD COLUMN IF NOT EXISTS cwe_ids TEXT[];
ALTER TABLE advisories ADD COLUMN IF NOT EXISTS vulnerability_category TEXT;

-- CVSS PROVENANCE (2026-09-09). A score with no source is a number whose
-- meaning can change without anyone noticing, and it did: the fleet severity
-- histogram alternated between 15/33/99/21 and 4/11/66/87 on IDENTICAL totals
-- of 168, because NVD and the CIRCL fallback expose different CVSS VERSIONS
-- for the same CVE and the picker takes whichever is present (v4 > v3.1 >
-- v3.0 > v2). Whichever source answered that day decided the score.
--
-- ⛔ These columns are descriptive, never an input to the priority tree. The
-- tree bands on cvss_score alone (CLAUDE.md rules 3 and 4); recording where a
-- score came from must not quietly become a second way to change a band.
ALTER TABLE advisories ADD COLUMN IF NOT EXISTS cvss_source TEXT;   -- nvd | circl | psirt | cveorg
ALTER TABLE advisories ADD COLUMN IF NOT EXISTS cvss_version TEXT;  -- '4.0' | '3.1' | '3.0' | '2.0'

CREATE INDEX IF NOT EXISTS idx_advisories_vendor ON advisories(vendor);
CREATE INDEX IF NOT EXISTS idx_advisories_kev_listed ON advisories(kev_listed);
CREATE INDEX IF NOT EXISTS idx_advisories_cvss_score ON advisories(cvss_score);
CREATE INDEX IF NOT EXISTS idx_advisories_published_at ON advisories(published_at);
CREATE INDEX IF NOT EXISTS idx_advisories_vulnerability_category ON advisories(vulnerability_category);

-- ⛔ THIS TABLE LIVES *AFTER* `advisories` BECAUSE IT REFERENCES IT, AND THAT
-- ORDER IS LOAD-BEARING. It used to sit ~430 lines earlier, beside
-- finding_acknowledgements, which reads better and could not be installed.
-- `lib/migrate.js` sends this whole file as ONE multi-statement batch, so a
-- forward foreign key aborts the entire migration:
--
--     relation "advisories" does not exist   (SQLSTATE 42P01)
--
-- ⛔ AND IT WAS INVISIBLE ON EVERY EXISTING SERVER. `CREATE TABLE IF NOT
-- EXISTS` guards CREATION; it says nothing about ORDER. Anywhere the table
-- already existed the reference resolved and the file ran clean, so this only
-- ever failed on a genuinely empty database -- found 2026-09-24 by the first
-- real fresh-install test, having shipped undetected. Do not move it back for
-- readability. tests/schemaOrder.test.js fails the build on a forward
-- reference so the next one cannot reach an installer.

-- Fleet Alerts/Events page: same ack pattern as finding_acknowledgements above,
-- but for device_cve_assessments rows (which have no ack column of their own).
-- Keyed on (device_id, advisory_id) -- NOT device_cve_assessments.id -- because
-- although that table is upserted (ON CONFLICT DO UPDATE, not delete+reinsert,
-- see versionMatcher.js), the natural key is what versionMatcher already
-- upserts on, so keying the ack the same way keeps both tables joinable on
-- the same pair reliably regardless of internal id churn.
CREATE TABLE IF NOT EXISTS cve_assessment_acknowledgements (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  advisory_id UUID NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'new', -- 'new' | 'acknowledged' | 'dismissed' | 'actioned'
  note TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (device_id, advisory_id)
);

CREATE INDEX IF NOT EXISTS idx_caa_device_id ON cve_assessment_acknowledgements(device_id);

-- Applicability predicates — curated data, not code. Empty until Phase 6 builds the
-- predicate evaluator; device_cve_assessments.config_applies defaults to 'unknown'
-- (tri-state, NOT 'no') whenever no row exists here for an advisory.
CREATE TABLE IF NOT EXISTS advisory_conditions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  advisory_id UUID NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
  vendor TEXT NOT NULL,
  condition_description TEXT,
  predicate_type TEXT, -- 'config_key_exists' | 'config_value_equals' | 'config_value_matches' | 'feature_enabled' | 'port_exposed' | 'admin_access_from_zone'
  predicate_config JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_advisory_conditions_advisory_id ON advisory_conditions(advisory_id);

CREATE TABLE IF NOT EXISTS device_cve_assessments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  advisory_id UUID NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
  version_affected BOOLEAN NOT NULL DEFAULT false,
  config_applies VARCHAR(10) NOT NULL DEFAULT 'unknown', -- 'yes' | 'no' | 'unknown'
  kev_listed BOOLEAN NOT NULL DEFAULT false,
  -- ⛔ TRI-STATE, and NULL is the resting state, not false.
  --   true   the vulnerable service was REACHED on this device from the
  --          internet (all four conditions in CLAUDE.md's log_hit rule)
  --   false  MEASURED, and not reached
  --   NULL   NOT MEASURED — lib/engines/logHit.js deliberately writes
  --          nothing for a device with no syslog coverage in the window,
  --          or with no collected device_interfaces rows (without which
  --          traffic TO the device cannot be told from traffic THROUGH it)
  --
  -- ⛔ It was NOT NULL DEFAULT false until 2026-09-09, which made the
  -- engine's documented skip UNREPRESENTABLE: both skip branches left the
  -- row alone, and the row was born `false`, so "never measured" and
  -- "measured, not reached" were the same stored value. Harmless while
  -- nothing rendered it — priority tree rule 2 only escalates on true —
  -- but it is the same failed-read-as-a-fact shape as hit_count's old
  -- DEFAULT 0, and the first UI to show it would have inherited the lie.
  --
  -- ⛔ No default. A row created without an explicit value is unmeasured,
  -- which is the truth at insert time.
  log_hit BOOLEAN,
  priority_band VARCHAR(20) NOT NULL DEFAULT 'monitor', -- 'patch_now' | 'scheduled' | 'monitor'
  fixed_in TEXT,
  is_fixed_recommended BOOLEAN NOT NULL DEFAULT false,
  assessed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  next_check_at TIMESTAMPTZ,
  UNIQUE (device_id, advisory_id)
);

CREATE INDEX IF NOT EXISTS idx_dca_device_id ON device_cve_assessments(device_id);
CREATE INDEX IF NOT EXISTS idx_dca_advisory_id ON device_cve_assessments(advisory_id);
CREATE INDEX IF NOT EXISTS idx_dca_priority_band ON device_cve_assessments(priority_band);

-- ─────────────────────────────────────────
-- VENDOR RECOMMENDED RELEASES
-- ─────────────────────────────────────────

CREATE TABLE IF NOT EXISTS vendor_recommended_releases (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vendor TEXT NOT NULL,
  product_line TEXT,
  version TEXT NOT NULL,
  version_tuple JSONB NOT NULL,
  is_recommended BOOLEAN NOT NULL DEFAULT false,
  is_stable BOOLEAN NOT NULL DEFAULT false,
  as_of_date DATE,
  notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_vrr_vendor ON vendor_recommended_releases(vendor);

-- ─────────────────────────────────────────
-- FEED SYNC LOG
-- ─────────────────────────────────────────

CREATE TABLE IF NOT EXISTS feed_sync_log (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  feed_name TEXT NOT NULL, -- 'cve_hub' | 'nvd' | 'paloalto_psirt' | 'fortinet_psirt' | 'kev' |
    -- 'cveorg' | 'epss' | 'cloud_apps'. Corrected twice now (2026-07-23 for the vendor PSIRT
    -- feeds, 2026-09-18 for the central feed and the enrichment ones) -- see CLAUDE.md's
    -- "Feed Sources" table for the full sync-order list, which is authoritative.
  status TEXT NOT NULL, -- 'success' | 'error' | 'failed' | 'partial' | 'skipped' | 'blocked'.
    -- 'skipped' is a RECORDED DECISION, not a result: the vendor-PSIRT inventory gate and the
    -- central-feed-delivered gate both write it rather than letting a feed silently stop
    -- appearing, and readers must not rank it with the failures. Documenting only three of the
    -- five here is how a reader concludes an unlisted status is impossible.
    -- 'blocked' is the PUBLISHER's decision rather than ours: the feed ran and was refused (a bot
    -- interstitial on every FortiGuard advisory page). Distinct from 'skipped' deliberately --
    -- collapsing them would claim SecVault chose not to collect, which it did not.
  inserted INTEGER NOT NULL DEFAULT 0,
  updated INTEGER NOT NULL DEFAULT 0,
  errors JSONB,
  duration_ms INTEGER,
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_feed_sync_log_feed_name ON feed_sync_log(feed_name);
CREATE INDEX IF NOT EXISTS idx_feed_sync_log_started_at ON feed_sync_log(started_at);

-- ─────────────────────────────────────────
-- OUTBOUND ALERTING (2026-08-01)
-- ─────────────────────────────────────────

-- Named outbound notification targets (Slack/Teams incoming webhooks, email,
-- a generic JSON webhook) — mirrors credential_profiles above: not
-- device-scoped, secret material (webhook URL / SMTP password) lives in
-- encrypted_data+iv via credStore.js's encrypt/decrypt, non-secret target
-- info (email to/from/host/port; {} for the webhook types, since the URL
-- itself IS the secret) lives in `config`. alert_types is a routing filter,
-- not a join table -- same "array beats a join table for small, curated
-- data" tradeoff audit_checks.standards already makes below. Populated by
-- lib/notificationChannels.js, sent to by lib/notify.js, read by
-- lib/engines/notificationDispatch.js's runNotificationDispatch() (see
-- services/engine-worker.js's runNotificationDispatchJob()).
-- last_success_at/last_error/last_error_at exist because a silently-failing
-- notification channel defeats the entire purpose of this feature -- unlike
-- a missing trend-metric datapoint elsewhere in this schema, this is
-- alerting infrastructure and its failures must be visible, not just logged.
CREATE TABLE IF NOT EXISTS notification_channels (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL UNIQUE,
  channel_type TEXT NOT NULL, -- 'slack_webhook' | 'teams_webhook' | 'email' | 'generic_webhook'
  enabled BOOLEAN NOT NULL DEFAULT true,
  -- The DEFAULT only applies to a row created by raw SQL; the app always sends
  -- an explicit list. It stayed at three while the vocabulary grew to five.
  alert_types TEXT[] NOT NULL DEFAULT ARRAY['patch_now_cve','compliance_critical','config_diff'],
  config JSONB NOT NULL DEFAULT '{}'::jsonb,
  encrypted_data TEXT NOT NULL,
  iv TEXT NOT NULL,
  last_success_at TIMESTAMPTZ,
  last_error TEXT,
  last_error_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Dedup ledger for runNotificationDispatch()'s poll job. natural_key is the
-- STABLE identity across each source table's own churn: device_cve_assessments
-- is upserted in place, keyed 'device_id:advisory_id'; audit_findings is
-- fully DELETE+reinserted every compliance run (see that table's own
-- comment above), keyed 'device_id:check_id' since audit_checks.id is
-- stable curated data; config_diffs is append-only, keyed on its own id.
-- cleared_at (nullable, rows are never deleted) is what lets a GENUINE
-- re-occurrence notify again -- a plain one-time UNIQUE row with no way to
-- "reopen" would otherwise suppress that alert_type/natural_key FOREVER
-- after its first firing, even if it later legitimately recurs (a fixed
-- compliance check failing again, a CVE re-entering patch_now). cleared_at
-- IS NULL means "currently open and already notified"; a cleared row is
-- re-claimed via ON CONFLICT DO UPDATE, never a fresh INSERT.
CREATE TABLE IF NOT EXISTS notification_dispatch_log (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  alert_type TEXT NOT NULL, -- 'patch_now_cve' | 'compliance_critical' | 'config_diff' |
    -- 'ingest_drop' | 'work_act_now' (the work queue's act_now band; natural_key is 'work:' + the
    -- queue item's own stable key, so one CVE across three firewalls stays ONE alert)
    -- ('compliance_report' is deliberately absent: it is schedule-driven by
    -- complianceReport.js and never passes through the dispatch loop.)
  natural_key TEXT NOT NULL,
  -- ⛔ NULLABLE, because not every alert HAS a device. A full ingest buffer
  -- refuses whatever arrives next, from whichever firewall; blaming one device
  -- would invent an attribution the data cannot support, so fetchOpenIngestDrop
  -- returns deviceId: null. Against NOT NULL that INSERT throws -- latent only
  -- because the alert could not reach a channel to be claimed in the first
  -- place. Relaxed 2026-09-21, in the same commit that made it deliverable.
  device_id UUID REFERENCES devices(id) ON DELETE CASCADE,
  dispatched_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  cleared_at TIMESTAMPTZ,
  UNIQUE (alert_type, natural_key)
);

-- ⛔ CREATE TABLE IF NOT EXISTS GUARDS CREATION ONLY -- every already-deployed
-- server keeps the old NOT NULL without this, and the first deviceless alert
-- crashes the dispatch job there while working perfectly on a fresh install.
ALTER TABLE notification_dispatch_log ALTER COLUMN device_id DROP NOT NULL;

CREATE INDEX IF NOT EXISTS idx_ndl_device_id ON notification_dispatch_log(device_id);
CREATE INDEX IF NOT EXISTS idx_ndl_alert_type_cleared ON notification_dispatch_log(alert_type, cleared_at);

-- ─────────────────────────────────────────
-- COMPLIANCE REPORTS (2026-08-02)
-- ─────────────────────────────────────────

-- Run-history log for the monthly fleet compliance PDF report (see
-- services/engine-worker.js's runComplianceReportJob() and
-- lib/engines/complianceReport.js). Same shape/purpose as feed_sync_log
-- above -- "did this scheduled thing run, when, how'd it go". `period` is
-- 'YYYY-MM', the calendar month the report covers.
--
-- The partial unique index (not a plain UNIQUE(period)) is the load-bearing
-- part: only ONE 'success' row can ever exist per period, but unlimited
-- 'error' rows can accumulate -- a transient SMTP failure on generation day
-- must be retryable (by the next cron tick, or by POST /api/compliance/
-- report/generate), never permanently block that month's report. This is a
-- real DB-level guarantee, not just an app-level "check the log first"
-- race, because runComplianceReportJob() runs BOTH on its monthly cron tick
-- AND once immediately on every SecVault-Engine startup (same pattern as
-- every other job in engine-worker.js), and this service restarts on every
-- deploy -- a deploy landing near the monthly tick is a real double-send
-- window without a hard constraint.
CREATE TABLE IF NOT EXISTS compliance_report_log (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  period TEXT NOT NULL, -- 'YYYY-MM'
  status TEXT NOT NULL, -- 'success' | 'error'
  recipient_count INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_compliance_report_log_period_success
  ON compliance_report_log(period) WHERE status = 'success';
CREATE INDEX IF NOT EXISTS idx_compliance_report_log_period ON compliance_report_log(period);

-- ─────────────────────────────────────────────────────────────────────────
-- Scheduled report delivery (v2.225.0)
-- ─────────────────────────────────────────────────────────────────────────
-- Generalises the monthly compliance report above to EVERY report in
-- lib/reports/catalogue.js. The compliance job is deliberately left alone:
-- it has its own log table, its own partial unique index and its own
-- `compliance_report` alert type, all of which are live on deployed servers.
-- Rewriting it to route through here would risk a double-send or a silent
-- stop on the one report customers already receive, for no new capability.
--
-- ⛔ NO `next_run_at` COLUMN, AND THAT IS THE CENTRAL DECISION. A stored
-- next-run timestamp is a verdict about the future that goes stale the moment
-- the schedule is edited, the clock changes or a deploy restarts the engine
-- mid-tick -- and a scheduler that trusts a stale one either double-sends or
-- silently stops. Due-ness is DERIVED at every tick from the schedule
-- definition plus the last SUCCESSFUL delivery period, which are both facts.
-- Same rule as segmentation's "no stored verdict column" and the config-drift
-- read-time computation.
--
-- ⛔ DELIVERY IS A NAMED notification_channels ROW, never an address list on
-- this table. SMTP configuration, secret storage and the readonly-grant
-- exclusion all already live there, and a second copy of a recipient list is
-- a second thing to keep in step. The channel must be an EMAIL channel: a
-- Slack or webhook channel cannot carry a PDF attachment, and the route
-- refuses one rather than queueing a delivery that can never succeed (the
-- same gate NotificationsPanel.js already applies to `compliance_report`).
--
-- ⛔ `report_id` IS A CATALOGUE ID, NOT AN FK, because the catalogue is code.
-- A schedule naming a report that no longer exists is therefore possible, and
-- it resolves to a NAMED FAILURE in report_delivery_log rather than being
-- silently skipped -- a schedule that stops producing anything with nothing
-- saying why is indistinguishable from one that was never due.
CREATE TABLE IF NOT EXISTS report_schedules (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  -- lib/reports/catalogue.js entry id, e.g. 'executive-summary'.
  report_id TEXT NOT NULL,
  -- The catalogue entry's declared params (e.g. {"standard":"PCI_DSS"}).
  -- Validated against that entry's own `choices` allow-list before insert:
  -- the catalogue is the allow-list, exactly as the download route treats it.
  params JSONB NOT NULL DEFAULT '{}'::jsonb,
  -- NULL = fleet scope. Set only for a report whose catalogue entry declares
  -- `scope: 'device'` or `optionalDevice: true`.
  --
  -- ⛔ ON DELETE CASCADE is correct here and is NOT the user_device_scopes
  -- trap: zero schedule rows means "nothing is scheduled", which is the same
  -- thing before and after a deletion. It widens no access and changes no
  -- other row's meaning.
  device_id UUID REFERENCES devices(id) ON DELETE CASCADE,
  -- 'daily' | 'weekly' | 'monthly'
  frequency TEXT NOT NULL,
  -- Server-local hour, 0-23. ⛔ SERVER-LOCAL, matching every fixed-HH:MM cron
  -- job in services/engine-worker.js -- which CLAUDE.md records as running in
  -- the server's own zone, not UTC. A schedule stored in UTC beside jobs that
  -- are not would drift by the offset and nothing would look broken.
  hour SMALLINT NOT NULL DEFAULT 6,
  -- weekly only: 0=Sunday .. 6=Saturday. NULL otherwise.
  day_of_week SMALLINT,
  -- monthly only: 1-28. ⛔ CAPPED AT 28, not 31: a schedule set to the 30th
  -- would silently never fire in February, which is a schedule that looks
  -- configured and is not.
  day_of_month SMALLINT,
  channel_id UUID NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
  -- ⛔ Disabled is a real state, not a deletion. An operator pausing a weekly
  -- report wants it back with its recipients and params intact.
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_by TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT report_schedules_frequency_chk
    CHECK (frequency IN ('daily', 'weekly', 'monthly')),
  CONSTRAINT report_schedules_hour_chk CHECK (hour BETWEEN 0 AND 23),
  CONSTRAINT report_schedules_dow_chk
    CHECK (day_of_week IS NULL OR day_of_week BETWEEN 0 AND 6),
  CONSTRAINT report_schedules_dom_chk
    CHECK (day_of_month IS NULL OR day_of_month BETWEEN 1 AND 28),
  -- ⛔ The grain field REQUIRED by the frequency must be present, and the one
  -- that is meaningless for it must be absent. Expressed in the DATABASE and
  -- not only in the route, because a weekly schedule with a NULL day_of_week
  -- has no defined firing day at all: it would either never fire or fire every
  -- day, and which one depends on how the resolver happens to be written.
  CONSTRAINT report_schedules_grain_chk CHECK (
    (frequency = 'daily'   AND day_of_week IS NULL     AND day_of_month IS NULL)
    OR (frequency = 'weekly'  AND day_of_week IS NOT NULL AND day_of_month IS NULL)
    OR (frequency = 'monthly' AND day_of_week IS NULL     AND day_of_month IS NOT NULL)
  )
);
CREATE INDEX IF NOT EXISTS idx_report_schedules_enabled
  ON report_schedules (enabled, frequency);
CREATE INDEX IF NOT EXISTS idx_report_schedules_channel
  ON report_schedules (channel_id);
CREATE INDEX IF NOT EXISTS idx_report_schedules_device
  ON report_schedules (device_id);

-- One row per delivery ATTEMPT, and the period key is what makes a schedule
-- idempotent.
--
-- ⛔ THE PARTIAL UNIQUE INDEX IS THE DOUBLE-SEND GUARANTEE, copied deliberately
-- from idx_compliance_report_log_period_success above and for the identical
-- reason: the dispatch job runs on a cron tick AND once at every engine
-- startup, and SecVault-Engine restarts on every deploy. Only ONE 'success'
-- row can exist per (schedule, period); unlimited 'error' rows may accumulate,
-- so a transient SMTP failure is retried on the next tick rather than
-- permanently consuming that period.
--
-- ⛔ `period` IS THE FIRING SLOT, NOT A TIMESTAMP: 'YYYY-MM-DD' for daily,
-- 'YYYY-Www' (ISO week) for weekly, 'YYYY-MM' for monthly. A timestamp would
-- make every retry a new slot and the unique index would guarantee nothing.
CREATE TABLE IF NOT EXISTS report_delivery_log (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  schedule_id UUID NOT NULL REFERENCES report_schedules(id) ON DELETE CASCADE,
  period TEXT NOT NULL,
  -- 'success' | 'error'
  status TEXT NOT NULL,
  recipient_count INTEGER NOT NULL DEFAULT 0,
  byte_count INTEGER,
  error TEXT,
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ,
  CONSTRAINT report_delivery_log_status_chk CHECK (status IN ('success', 'error'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_report_delivery_log_slot_success
  ON report_delivery_log (schedule_id, period) WHERE status = 'success';
CREATE INDEX IF NOT EXISTS idx_report_delivery_log_schedule
  ON report_delivery_log (schedule_id, started_at DESC);

-- ─────────────────────────────────────────────────────────────────────────
-- Custom reports (v2.226.0) — a SAVED SELECTION OF SECTIONS
-- ─────────────────────────────────────────────────────────────────────────
-- A custom report is a named, ordered selection of sections that ALREADY EXIST
-- in a shipped report, rendered through the same pdfkit chassis and downloaded
-- through the same route. lib/reports/customReport.js holds the section
-- registry; lib/reports/customReportData.js is the plumbing.
--
-- ⛔ SECTION IDS ONLY. NEVER RENDERED CONTENT, AND NEVER SQL. A stored document
-- goes stale and is then read as a current measurement — the defect the whole
-- product is built to refuse, and the reason segmentation and application
-- intent store no verdict either. A stored QUERY would make this a query
-- builder, which would produce documents whose numbers no engine stands behind;
-- every figure in this product is supposed to carry an engine and a
-- measurement, and a predicate an operator typed carries neither.
--
-- ⛔ A SECTION ID IS CODE, like a lib/reports/catalogue.js report id, so it is
-- TEXT and not an FK — there is no table of sections to point at. A saved
-- report can therefore outlive a section, exactly as report_schedules.report_id
-- can outlive a report, and the consequence is handled the same way: a
-- withdrawn section is a NAMED, VISIBLE failure on the cover, in place of the
-- section itself and in the closing gaps list, never a silently shorter
-- document. A document that quietly loses a section is indistinguishable from
-- one that was never asked for it.
--
-- ⛔ TEXT[] AND NOT jsonb, BECAUSE ORDER IS THE DOCUMENT'S ORDER. CLAUDE.md
-- records that jsonb does not preserve object key order; array order it does
-- keep, but a TEXT[] is typed, ordered, and cannot be mistaken for a nested
-- structure that a later session might start comparing with JSON.stringify.
--
-- ⛔ INSTALLATION-WIDE, NOT PER-USER, AND THAT IS A DELIBERATE DEPARTURE FROM
-- saved_views. A saved view is one person's filter: it changes no shared
-- meaning and is ungated for that reason. A custom report is a TEMPLATE FOR AN
-- AUDIT ARTEFACT that leaves the building. If two people can hold different
-- definitions under the name "Quarterly Board Pack", the same title means two
-- different documents and the cover page cannot say whose version it is —
-- which is the mislabelled-artefact failure this product refuses everywhere
-- else. So there is NO user_id: the row belongs to the installation, and
-- `created_by` is provenance rather than ownership. Mutation is gated on
-- manage_settings (the same call the report SCHEDULES route makes, one surface
-- over); DOWNLOADING stays on the catalogue entry's own capability, so every
-- role can still use what an administrator defined.
--
-- ⛔ NO device_id COLUMN, AND THE REASON IS A TRAP THIS CODEBASE HAS ALREADY
-- PAID FOR. A nullable device_id would have to be ON DELETE SET NULL to keep
-- device deletion working, and that silently WIDENS a report from one firewall
-- to the whole fleet the day that firewall is retired — the
-- user_device_scopes-emptying failure with a PDF on the end of it. ON DELETE
-- CASCADE is no better: it would delete the operator's saved definition
-- because an unrelated firewall was removed. Custom reports are fleet-scoped,
-- and a per-firewall document is what the shipped reports' own optionalDevice
-- filter is for.
CREATE TABLE IF NOT EXISTS custom_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  -- Optional second line on the cover. NULL, never '' — an absent subtitle and
  -- an empty one are the same fact and only one of them should be storable.
  subtitle TEXT,
  -- lib/reports/customReport.js section ids, IN THE ORDER THEY RENDER.
  sections TEXT[] NOT NULL,
  created_by TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- ⛔ AN EMPTY SELECTION IS REFUSED BY THE DATABASE AS WELL AS BY THE API,
  -- the same doubling config retention uses for its delete protections. A
  -- zero-section PDF is a document that looks like a report and says nothing,
  -- and somebody would file it.
  --
  -- ⛔ cardinality(), NOT array_length(). array_length('{}', 1) is NULL, and
  -- `NULL >= 1` is NULL, which a CHECK treats as SATISFIED — so the obvious
  -- spelling of this constraint is a guard that cannot fire. cardinality('{}')
  -- is 0 and fails.
  CONSTRAINT custom_reports_sections_chk CHECK (cardinality(sections) >= 1),
  CONSTRAINT custom_reports_name_chk CHECK (btrim(name) <> '')
);
-- ⛔ ONE NAME, ONE DOCUMENT, CASE-INSENSITIVELY. Two definitions called "Board
-- Pack" and "board pack" produce two different PDFs under one spoken name, and
-- an auditor holding both has no way to tell which is which. Enforced on
-- lower(name) rather than with a _normalised column because nothing needs to
-- read the normalised form back (the ldap_role_mappings split exists because
-- its panel displays the operator's own spelling AND matches on the
-- normalisation; here the operator's own spelling is the only form shown).
CREATE UNIQUE INDEX IF NOT EXISTS uq_custom_reports_name
  ON custom_reports (lower(btrim(name)));

-- ─────────────────────────────────────────────────────────────────────────
-- Device lifecycle & health (added 2026-08-03)
-- ─────────────────────────────────────────────────────────────────────────
-- Four latest-snapshot tables (DELETE + reinsert per device on every successful
-- pull, same lifecycle as network_objects/device_interfaces/vpn_ipsec_tunnels --
-- "what is true now", no history). Populated ONLY for adapters implementing the
-- optional getLicenses()/getHaStatus()/getDiskUsage() methods, and for content
-- versions, only for adapters whose getVersion() returns contentVersions --
-- Palo Alto (both transports) as of this add. A device whose adapter lacks these
-- simply has zero rows, the same "missing capability, not an error" treatment
-- every other optional adapter method already gets.
--
-- Every one is written ONLY after a successful pull, so a failed poll leaves the
-- last-known-good rows intact rather than blanking a device's licence/HA state.

-- One row per licence/entitlement on the device (a real PA-440 reports ~11:
-- support contract, threat prevention, URL filtering, GlobalProtect, WildFire...).
CREATE TABLE IF NOT EXISTS device_licenses (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  feature TEXT NOT NULL, -- e.g. 'Threat Prevention', 'Premium', 'Standard'
  description TEXT,
  serial TEXT,
  issued_at DATE,
  -- ⛔ Tri-state, do not collapse. expires_at non-null = a real parsed date;
  -- NULL + expires_raw='Never' = a genuinely perpetual licence (Palo Alto
  -- reports this verbatim for e.g. Virtual Systems); NULL + any other
  -- expires_raw = the vendor string did not parse and this licence's expiry is
  -- UNKNOWN. An unknown expiry must never be rendered as "expiring" or as
  -- "fine" -- see lib/engines/deviceHealth.js's licenseStatus().
  expires_at DATE,
  expires_raw TEXT, -- the vendor's own string, kept verbatim
  expired BOOLEAN, -- the device's OWN verdict, not ours (nullable = not reported)
  authcode TEXT,
  raw JSONB,
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_device_licenses_device_id ON device_licenses(device_id);
CREATE INDEX IF NOT EXISTS idx_device_licenses_expires_at ON device_licenses(expires_at);

-- Exactly one row per device (UNIQUE(device_id)) -- a device is either in an HA
-- pair or it is not. Written for every device the adapter can ask, INCLUDING
-- standalone ones (enabled=false), so "standalone" is a positively-collected
-- fact rather than indistinguishable from "never collected".
CREATE TABLE IF NOT EXISTS device_ha_status (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL UNIQUE REFERENCES devices(id) ON DELETE CASCADE,
  enabled BOOLEAN NOT NULL,
  mode TEXT, -- e.g. 'Active-Passive'
  group_id TEXT,
  local_state TEXT, -- 'active' | 'passive' | ... (vendor string preserved)
  peer_state TEXT,
  peer_mgmt_ip TEXT,
  peer_serial TEXT,
  peer_connection_status TEXT, -- 'up' | 'down' | ...
  config_sync_state TEXT, -- e.g. 'synchronized'
  -- Present when the device reports WHY a member last went non-functional
  -- (live examples: 'Link down', 'User requested'). Its mere presence is not
  -- automatically a fault -- 'User requested' is a deliberate admin action.
  last_nonfunctional_reason TEXT,
  -- ⛔ Tri-state: true = every component the device compared reported Match;
  -- false = at least one Mismatch; NULL = the device reported no Version
  -- Compatibility block at all (standalone, or an older PAN-OS). Never default
  -- NULL to true -- that would silently claim a pair is version-consistent.
  version_compat_ok BOOLEAN,
  version_compat JSONB, -- per-component Match/Mismatch map, as reported
  raw JSONB,
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_device_ha_status_device_id ON device_ha_status(device_id);

-- One row per mounted filesystem (a real PAN-OS box reports 7-9).
-- Sizes are kept as the device's own human-readable `df -h` strings ('21G',
-- '5.9G') and NOT parsed to bytes: the unit rounding in df -h output makes a
-- byte figure falsely precise, and use_percent -- which is what the UI actually
-- bands on -- is already exact and unambiguous.
CREATE TABLE IF NOT EXISTS device_disk_usage (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  filesystem TEXT NOT NULL, -- e.g. '/dev/mmcblk0p8'
  mounted_on TEXT, -- e.g. '/opt/panlogs'
  size_raw TEXT,
  used_raw TEXT,
  avail_raw TEXT,
  use_percent INTEGER, -- 0-100, NULL when unparseable
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_device_disk_usage_device_id ON device_disk_usage(device_id);

-- Content/signature versions already present in `show system info` (which
-- getVersion() ALREADY fetches -- no extra device command is issued for this).
-- Previously these landed only as opaque keys inside device_configs.config_parsed
-- .system_info and were never queryable; this extracts them so "signatures older
-- than N days" is answerable.
CREATE TABLE IF NOT EXISTS device_content_versions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  component TEXT NOT NULL, -- 'app'|'av'|'threat'|'wildfire'|'url_filtering'|'device_dictionary'
  version TEXT,
  released_at TIMESTAMPTZ, -- NULL when the device reports no/unparseable release date
  raw JSONB,
  collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_device_content_versions_device_id ON device_content_versions(device_id);

-- Baseline config drift (added 2026-08-03).
-- An operator-designated known-good config snapshot per device. Drift is then
-- "latest vs baseline", which is a genuinely different question from
-- config_diffs' "latest vs previous pull" -- consecutive-pull diffing cannot
-- detect drift, because the comparison target may itself already be drifted.
--
-- This flags a device_configs row (which carries config_parsed) and NOT a
-- config_backups row (which stores only raw text and would need vendor-specific
-- re-parsing to diff).
ALTER TABLE device_configs ADD COLUMN IF NOT EXISTS is_baseline BOOLEAN NOT NULL DEFAULT false;
-- Partial unique index, not app logic: at most ONE baseline per device is a real
-- DB guarantee (same technique as idx_compliance_report_log_period_success above).
CREATE UNIQUE INDEX IF NOT EXISTS idx_device_configs_one_baseline_per_device
  ON device_configs(device_id) WHERE is_baseline;

-- Write-time snapshot dedupe (added 2026-09-09).
--
-- device_configs stored ONE FULL SNAPSHOT PER DEVICE PER PULL whether or not
-- anything had changed: 540 MB of the live database. Measured with the change
-- engine's OWN emptiness test, 93.3% of consecutive snapshot pairs were "no
-- change". lib/engines/configRetention.js bounds that growth; it never stopped
-- it being created.
--
-- The objection that kept this undone, and how these three columns answer it:
-- a stored row is not only a payload, it is EVIDENCE THAT A COLLECTION
-- SUCCEEDED AT TIME T. Simply skipping the INSERT would destroy that evidence
-- -- a successful read recorded as nothing, the mirror image of this
-- codebase's most-repeated bug. So the evidence is kept SEPARATELY from the
-- payload: an unchanged pull UPDATEs the existing row instead of inserting a
-- new one, moving collected_at forward to the new observation, leaving
-- first_collected_at where it was, and incrementing observation_count. The row
-- then states "this configuration was observed from first_collected_at to
-- collected_at, observation_count times" -- which no run of duplicate rows
-- ever said out loud.
--
-- collected_at KEEPS ITS EXISTING MEANING: the most recent moment this
-- configuration was observed, which is exactly what the newest duplicate row
-- carried before. Every existing reader (ORDER BY collected_at DESC LIMIT 1,
-- "Config as of ...", lastConfigAt, the version picker, retention's own
-- ranking) therefore keeps working unchanged. first_collected_at is a NEW
-- fact, not a redefinition of an old one.
ALTER TABLE device_configs ADD COLUMN IF NOT EXISTS first_collected_at TIMESTAMPTZ;
-- Successful collections that observed this configuration. 1 for every
-- pre-existing row, which is exactly what each of them represented.
ALTER TABLE device_configs ADD COLUMN IF NOT EXISTS observation_count INTEGER NOT NULL DEFAULT 1;
-- Fingerprint of the payload actually stored in THIS row (expression below).
-- NULL means "not computed", never "no content" -- the usual tri-state
-- discipline. It is NOT the dedupe decision (that is the change engine's, in
-- lib/adapters/index.js): an exact-byte hash was measured against the live
-- fleet and matches only 2.8% of consecutive snapshots, because Palo Alto's
-- parsed tree and Fortinet's raw text each carry volatile bytes that change on
-- nearly every pull. What the hash IS for is making an exact duplicate
-- provable to a later analysis or collapse pass.
ALTER TABLE device_configs ADD COLUMN IF NOT EXISTS content_hash TEXT;

-- Order matters, and `ADD COLUMN ... DEFAULT now()` would have been WRONG:
-- adding a column WITH a default fills every EXISTING row with that default,
-- so all 2,160 historical rows would have claimed they were first collected at
-- migration time -- a fabricated fact. The default is therefore attached AFTER
-- the column exists, then historical rows are backfilled from the only true
-- answer available for them (their own collected_at), then the column is made
-- NOT NULL. Setting the default before the backfill also means a row inserted
-- concurrently cannot land NULL and fail the SET NOT NULL. All three
-- statements are idempotent.
ALTER TABLE device_configs ALTER COLUMN first_collected_at SET DEFAULT now();
UPDATE device_configs SET first_collected_at = collected_at WHERE first_collected_at IS NULL;
ALTER TABLE device_configs ALTER COLUMN first_collected_at SET NOT NULL;

-- ONE-TIME, IDEMPOTENT hash backfill. `WHERE content_hash IS NULL` makes every
-- run after the first a no-op (the write path always sets the hash), so this
-- costs one pass over the table on the deploy that introduces it and nothing
-- afterwards. It deliberately DELETES NOTHING: computing a hash is safe;
-- collapsing existing history is a separate decision that nothing here takes.
--
-- THIS EXPRESSION IS DUPLICATED IN lib/adapters/index.js (CONTENT_HASH_SQL)
-- AND THE TWO COPIES MUST STAY IN STEP. They differ in exactly one respect --
-- this one names config_raw/config_parsed, the write path binds $2/$3 -- and
-- must agree on everything else. tests/configSnapshotDedupe.test.js normalises
-- those two operand spellings away and asserts the remainder is
-- character-for-character equal. If they drift, a backfilled row and a freshly
-- written one holding the same content would carry different hashes. It is
-- computed in SQL on both sides on purpose: config_parsed is jsonb and
-- PostgreSQL re-normalises key order and whitespace on storage, so a hash taken
-- over JSON.stringify() in Node could never equal one taken over the stored
-- value. Hashing config_parsed::text hashes WHAT IS ACTUALLY STORED -- which is
-- also, per CLAUDE.md's redaction rules, already-redacted text, because every
-- adapter redacts before getConfig() returns.
UPDATE device_configs
   SET content_hash = encode(
         sha256(convert_to(coalesce(config_raw, '') || chr(10) || coalesce(config_parsed::text, ''), 'UTF8')),
         'hex')
 WHERE content_hash IS NULL;

-- Supports "which other rows for this device hold this exact content", which
-- is the question a future exact-duplicate collapse pass would ask.
CREATE INDEX IF NOT EXISTS idx_device_configs_device_content_hash
  ON device_configs(device_id, content_hash);

-- Readonly diagnostic roles + per-table grants are NOT created here.
-- Creating a ROLE requires CREATEROLE/superuser privilege, which secvault_user
-- (the account this file normally runs as, via lib/migrate.js) does not have —
-- see lib/schema-grants.sql, which is applied separately with elevated
-- privileges and is allowed to fail without aborting table creation.

-- ===========================================================================
-- Phase 8 — Syslog ingestion (added 2026-09-08)
-- ===========================================================================
-- Replaces ManageEngine Firewall Analyzer, which took ~1,083 datagrams/sec
-- (~93M events/day) from 27 devices on this same host.
--
-- Retention model (see CLAUDE.md's Phase 8 section):
--   syslog_events            RAW, ~30 days, DAILY PARTITIONS, dropped by partition
--   syslog_rollup_hourly     permanent, low-cardinality traffic/severity counts
--   syslog_rule_hits_hourly  permanent, per-rule usage evidence
--
-- ⛔ Raw events are dropped by DROPPING A PARTITION, never by DELETE. A DELETE
-- of ~93M rows/day would generate more WAL and vacuum work than the ingest
-- itself and would never reclaim space in practice.

CREATE TABLE IF NOT EXISTS syslog_events (
  id            BIGSERIAL,
  -- When WE observed it. Always known, so this is the partition key: an event
  -- whose own timestamp is missing or garbage must still land somewhere.
  received_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- ⛔ The DEVICE's timestamp, and NULLABLE on purpose. RFC 3164 carries no
  -- year and no timezone; when it cannot be resolved confidently this stays
  -- NULL rather than being defaulted to received_at, which would silently turn
  -- "we could not tell when this happened" into a precise-looking fact.
  event_at      TIMESTAMPTZ,
  -- True when event_at was derived from a format with no timezone, so the
  -- collector's local zone was assumed. Consumers can surface the caveat.
  tz_assumed    BOOLEAN NOT NULL DEFAULT false,
  source_ip     INET NOT NULL,
  -- NULL = the sender was not matched to a row in devices. Never invent one.
  device_id     UUID REFERENCES devices(id) ON DELETE SET NULL,
  -- NULL = vendor not confidently identified. There is deliberately no
  -- 'generic' bucket: a guessed vendor mis-parses every field after it.
  vendor        TEXT,
  facility      SMALLINT,
  severity      SMALLINT,
  hostname      TEXT,
  program       TEXT,
  -- Normalized traffic fields. All nullable: a SYSTEM or THREAT log carries
  -- none of them, and a null here means "not present in this event".
  action        TEXT,
  src_ip        INET,
  dst_ip        INET,
  src_port      INTEGER,
  dst_port      INTEGER,
  protocol      TEXT,
  application   TEXT,
  src_zone      TEXT,
  dst_zone      TEXT,
  -- Rule identity as the DEVICE reported it, not yet resolved to
  -- firewall_rules. Fortinet sends policyid + poluuid; Palo Alto sends only a
  -- name. Resolution to firewall_rules is Phase 8b and deliberately not done
  -- at ingest time -- correlating 93M events/day inline would couple ingest
  -- throughput to the rule table.
  rule_id       TEXT,
  rule_uuid     TEXT,
  rule_name     TEXT,
  bytes_sent    BIGINT,
  bytes_received BIGINT,
  -- The raw line, always kept even when nothing above could be parsed.
  -- Losing a log line is worse than storing one we did not understand.
  message       TEXT NOT NULL,
  PRIMARY KEY (received_at, id)
) PARTITION BY RANGE (received_at);

-- Fields both vendors were ALREADY sending and SecVault was throwing away
-- (added 2026-09-08). ⛔ Each needs its own ALTER: the CREATE TABLE above
-- guards the TABLE, never a column, so a deployed server keeps the old shape
-- and the first query selecting one of these crashes with "column does not
-- exist" while the CREATE TABLE body still looks correct in the diff.
--
-- ⛔ These populate GOING FORWARD ONLY. Rows already stored keep NULL, and
-- that must not be backfilled with a guess -- the raw message is still there
-- for anyone who wants to re-derive it deliberately.
ALTER TABLE syslog_events ADD COLUMN IF NOT EXISTS log_subtype TEXT;
ALTER TABLE syslog_events ADD COLUMN IF NOT EXISTS src_user TEXT;
-- Country as the DEVICE reported it. FortiOS says "Reserved" for RFC1918;
-- that is a real answer and is kept verbatim, not rewritten.
ALTER TABLE syslog_events ADD COLUMN IF NOT EXISTS src_country TEXT;
ALTER TABLE syslog_events ADD COLUMN IF NOT EXISTS dst_country TEXT;
ALTER TABLE syslog_events ADD COLUMN IF NOT EXISTS url_category TEXT;
ALTER TABLE syslog_events ADD COLUMN IF NOT EXISTS url_hostname TEXT;
ALTER TABLE syslog_events ADD COLUMN IF NOT EXISTS threat_name TEXT;
-- The vendor's own severity word, unnormalized. PAN-OS and FortiOS use
-- different vocabularies; threatSeverityRank() in vendorParsers.js maps both
-- onto one scale at READ time and returns null for anything unrecognized.
ALTER TABLE syslog_events ADD COLUMN IF NOT EXISTS threat_severity TEXT;

-- ⛔ message becomes NULLABLE (2026-09-08). NULL does NOT mean "no raw line
-- existed" -- it means the line lives in the COMPRESSED ARCHIVE rather than
-- the database. The archive keeps every line unconditionally; this only
-- decides what stays searchable in SQL.
--
-- Measured on the live fleet: message is 755 of 1,122 bytes per row, 67% of
-- the whole database, and for a fully parsed event every field in it already
-- has its own column. Keeping it only for the 8.3% that is security-relevant
-- (unparsed, non-traffic, or denied) is what makes 30-day retention fit.
-- See shouldKeepRawMessage() in lib/syslog/eventShape.js.
ALTER TABLE syslog_events ALTER COLUMN message DROP NOT NULL;

-- ⛔ Added 2026-09-09 for VPN login locations. CREATE TABLE IF NOT EXISTS
-- guards TABLE creation only, never a column, so an already-deployed server
-- needs this ALTER or the first query selecting it crashes with "column does
-- not exist" -- and the CREATE TABLE body above would still LOOK correct in the
-- diff, which is what makes this easy to repeat.
ALTER TABLE syslog_events ADD COLUMN IF NOT EXISTS auth_outcome TEXT;

CREATE INDEX IF NOT EXISTS idx_syslog_events_device_time ON syslog_events (device_id, received_at DESC);

-- ⛔ NO index on source_ip, dropped 2026-09-09 for the same measured reason as
-- the per-rule index below. Live, on every partition since ingest began:
--   device_id_received_at_idx   24 scans   653 MB
--   source_ip_received_at_idx    0 scans   588 MB   <- this one
-- Zero scans, ~588 MB/day, ~17.6 GB across the 30-day window, plus the
-- per-insert write cost at ~1,400 events/sec. It is redundant by construction:
-- the collector derives device_id from source_ip via its IP->device map, so
-- every query that could use it already has the better column. Unmatched-sender
-- questions go through syslog_ingest_stats.unknown_source or the rollups.
-- Re-adding it needs a measured read pattern the rollups genuinely cannot serve.
DROP INDEX IF EXISTS idx_syslog_events_source_time;
-- ⛔ NO per-rule index on the RAW table, deliberately. It was created on
-- 2026-09-08 and dropped the same day after measurement: 60 MB per 2.5M rows
-- with ZERO index scans, i.e. ~8.7 GB/day of pure write amplification at the
-- observed 1,400 events/sec. Per-rule questions are answered by
-- syslog_rule_hits_daily, which exists precisely so the raw table does not
-- have to carry that index. Re-adding it needs a measured read pattern that
-- the rollup genuinely cannot serve.
DROP INDEX IF EXISTS idx_syslog_events_rule;

-- Low-cardinality permanent aggregate: roughly (devices x actions x severities)
-- rows per hour, so a few hundred a day rather than tens of millions.
-- ⛔ UNIQUE NULLS NOT DISTINCT (PostgreSQL 15+) is what lets the grouping keys
-- stay honestly NULLABLE. Without it, NULLs would compare unequal and every
-- flush would insert a duplicate "unknown vendor" row instead of incrementing
-- one; the alternative -- sentinel strings like 'unknown' -- is exactly the
-- fabricated-value pattern this codebase bans.
CREATE TABLE IF NOT EXISTS syslog_rollup_hourly (
  id             BIGSERIAL PRIMARY KEY,
  bucket_hour    TIMESTAMPTZ NOT NULL,
  source_ip      INET NOT NULL,
  device_id      UUID REFERENCES devices(id) ON DELETE SET NULL,
  vendor         TEXT,
  action         TEXT,
  severity       SMALLINT,
  event_count    BIGINT NOT NULL DEFAULT 0,
  bytes_sent     BIGINT,
  bytes_received BIGINT,
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT uq_syslog_rollup_hourly UNIQUE NULLS NOT DISTINCT
    (bucket_hour, source_ip, device_id, vendor, action, severity)
);
CREATE INDEX IF NOT EXISTS idx_syslog_rollup_hourly_time ON syslog_rollup_hourly (bucket_hour DESC);

-- (The original DAILY per-rule rollup lived here. It was replaced by the HOURLY
-- version further down the same day -- see that block for why the daily bucket
-- was wrong. Removed rather than left to be created-then-dropped on every
-- fresh install.)

-- Per-run ingest health. ⛔ `dropped` is the number the operator actually needs:
-- a collector that silently loses datagrams under load looks identical to a
-- quiet network. It is recorded per flush, never inferred.
CREATE TABLE IF NOT EXISTS syslog_ingest_stats (
  id             BIGSERIAL PRIMARY KEY,
  recorded_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  received       BIGINT NOT NULL DEFAULT 0,
  parsed         BIGINT NOT NULL DEFAULT 0,
  stored         BIGINT NOT NULL DEFAULT 0,
  dropped        BIGINT NOT NULL DEFAULT 0,
  unknown_vendor BIGINT NOT NULL DEFAULT 0,
  unknown_source BIGINT NOT NULL DEFAULT 0,
  -- ⛔ NULLABLE, AND THE NULL MEANS "COULD NOT BE READ". It was
  -- `INTEGER NOT NULL DEFAULT 0`, so when the collector's readdir on the spool
  -- directory failed -- a permission change, a remounted volume -- there was
  -- no value available to mean "unknown" and the failure was recorded as a
  -- CONFIRMED EMPTY QUEUE, in the one durable record of collector health,
  -- while the retry mechanism behind it was dead. The failed-read-as-a-fact
  -- rule, inside the table that exists to make ingest loss visible.
  -- ⛔ `max(spool_backlog)` SKIPS NULLS, so a window holding one real reading
  -- still reports it and a window holding none reports NULL -- which both
  -- consumers (lib/serverHealth.js, lib/syslog/trafficStats.js) already render
  -- as "not measured" rather than zero.
  spool_backlog  INTEGER,
  batch_ms       INTEGER
);
CREATE INDEX IF NOT EXISTS idx_syslog_ingest_stats_time ON syslog_ingest_stats (recorded_at DESC);
-- ⛔ THE CREATE ABOVE REACHES FRESH INSTALLS ONLY. Every deployed server
-- already HAS this table, so the nullability change has to be stated again as
-- an ALTER or the reference fleet keeps `NOT NULL DEFAULT 0` for ever and goes
-- on recording an unreadable spool directory as an empty one. The exact trap
-- this file's own header names. Both statements are idempotent.
ALTER TABLE syslog_ingest_stats ALTER COLUMN spool_backlog DROP NOT NULL;
-- ⛔ AND THE DEFAULT GOES WITH IT. Left in place, a writer that OMITS the
-- column would get a confident 0 -- the same fabricated measurement by a
-- different route. An omitted column must now yield NULL.
ALTER TABLE syslog_ingest_stats ALTER COLUMN spool_backlog DROP DEFAULT;

-- ⛔ THE ONE KIND OF LOSS syslog_ingest_stats CANNOT SEE (added 2026-10-19).
-- `dropped` counts buffer overflow honestly, but it can only count datagrams
-- that REACHED the process. While SecVault-Collector is stopped nothing is
-- listening on 514, so the OS discards every datagram before any socket sees
-- it -- UDP has no retry and nothing anywhere records that it happened. A
-- deploy costs 144-182s of that (measured over three consecutive real deploys
-- on the reference fleet), which at the observed 381-1,280 events/sec is tens
-- of thousands of security events that exist in no table and in no counter.
-- By this schema's own standard -- "a collector that silently loses datagrams
-- under load is indistinguishable from a quiet network" -- that gap had to
-- become visible, and the deploy window is knowable even though its contents
-- are not.
--
-- ⛔ ONE ROW PER COLLECTOR START, AND IT RECORDS A WINDOW, NEVER AN EVENT
-- COUNT. How many datagrams arrived while nothing was listening is genuinely
-- unknowable -- they were never received, parsed or stored -- and multiplying
-- a neighbouring rate by the gap would manufacture a measurement out of an
-- absence, which is the bug class this file names most often. The window is a
-- fact; the contents are not.
--
-- ⛔ gap_seconds IS AN UPPER BOUND and `reason` says so. It is measured from
-- the last successful flush, and the previous process may have kept listening
-- for up to one flush interval after it -- so the true deaf window is
-- `gap_seconds` minus at most SYSLOG_FLUSH_MS. Overstating a gap is the safe
-- direction; understating one hides loss.
--
-- ⛔ NULL gap_seconds IS "COULD NOT BE DETERMINED", NEVER ZERO. A first-ever
-- start has no previous flush to measure from and is not an outage;
-- `reason` separates first_start / measured / unreadable so the three can
-- never be read as the same thing.
CREATE TABLE IF NOT EXISTS syslog_ingest_gaps (
  id           BIGSERIAL PRIMARY KEY,
  detected_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_stat_at TIMESTAMPTZ,
  gap_seconds  INTEGER,
  reason       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_syslog_ingest_gaps_time ON syslog_ingest_gaps (detected_at DESC);

-- ⛔ IS THE COLLECTOR ACTUALLY LISTENING? Nothing could answer that (roadmap
-- row 36). `sock.bind`/`server.listen` reported a failure only through an
-- 'error' handler that logged and returned; `main()` never inspected the
-- outcome and printed `collector ready.` regardless. A process that bound
-- NOTHING therefore stayed alive looking healthy, and the only liveness signal
-- in the product -- `max(recorded_at) FROM syslog_ingest_stats` -- is written
-- by `doFlush()` ONLY when there is a batch. So a deaf collector and a quiet
-- fleet produced byte-identical evidence, which is the pair
-- `lib/syslog/collectorConfig.js`'s header already names as the thing that
-- "look[s] identical from the inside".
--
-- ⛔ A LOG LINE IS NOT A HEALTH SIGNAL, which is why this is a table.
-- `engine.log` is not a product surface, and the operator who needs this is
-- looking at the dashboard after a deploy.
--
-- ⛔ ONE ROW PER OBSERVATION, NOT PER COLLECTOR. The newest row is the current
-- state: a start writes one, and a later rebind (a port released by whatever
-- was holding it) writes another. Restarts are rare -- a handful per year --
-- so this table stays in the low hundreds of rows and needs no retention.
--
-- ⛔ FOUR STATES, AND `unknown` IS NOT `deaf`. A bind that reports neither
-- success nor failure within its timeout is UNKNOWN; recording it as deaf
-- would send an operator to restart a service that may be working perfectly,
-- and recording it as listening is the failed-read-as-a-fact bug in the one
-- signal built to prevent it. `deaf` requires that EVERY listener be a
-- confirmed failure -- or that there be no configured port at all, which is
-- its own way of hearing nothing.
--
-- ⛔ `bound` AND `failed` ARE NEVER SUMMED INTO A COUNT. They are different
-- facts with different first steps, and the failure text carries the reason
-- ('udp/514: bind EADDRINUSE 0.0.0.0:514') that names what to go and look at.
CREATE TABLE IF NOT EXISTS syslog_listener_state (
  id          BIGSERIAL PRIMARY KEY,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  state       TEXT NOT NULL,                      -- listening | partial | deaf | unknown
  bound       TEXT[] NOT NULL DEFAULT '{}',       -- {'udp/514','tcp/514'}
  failed      TEXT[] NOT NULL DEFAULT '{}',       -- {'udp/514: bind EADDRINUSE ...'}
  detail      TEXT                                -- 'startup' | 'rebound'
);
CREATE INDEX IF NOT EXISTS idx_syslog_listener_state_time ON syslog_listener_state (recorded_at DESC);

-- ⛔ THE SAME ARGUMENT AS THE TABLE ABOVE, FOR THE WATCHLIST (roadmap row 86c).
-- `services/collector.js` has always tracked `indicatorsLoadedAt` and its own
-- comment claimed "this is where the distinction is kept" for the Phase 3
-- surface -- but it reached nothing except LOG LINES. No reader existed in
-- services/, lib/, app/ or components/. So if the collector starts while the
-- database is unreachable, the index stays empty, the per-event hook is skipped
-- entirely, and `/indicators` goes on reporting "1,266 armed" while NOTHING is
-- matched at ingest: the watchlist inert with every surface green, which is the
-- exact shape that feature's whole design is written against.
--
-- ⛔ A LOG LINE IS NOT A HEALTH SIGNAL. Identical reasoning to
-- syslog_listener_state, which exists because "we are listening and receiving
-- nothing" and "we are not listening where they are sending" look the same from
-- the inside.
--
-- ⛔ `armed` IS NULLABLE AND THAT IS THE POINT. Until a load SUCCEEDS there is
-- no armed count, and writing 0 would assert "the watchlist is empty" -- a
-- fabricated measurement of exactly the thing in doubt. NULL means NOT MEASURED;
-- `loaded_at` NULL means the list has never been read at all.
--
-- ⛔ WRITTEN ON CHANGE, NOT EVERY CYCLE. refreshIndicators runs every 5
-- minutes; a row per run would be ~105,000 rows a year of mostly identical
-- facts. Every row here is therefore a real transition, and STALENESS is
-- derived at READ time from `loaded_at` rather than stored -- the rule this
-- codebase applies to every derived status.
CREATE TABLE IF NOT EXISTS syslog_indicator_state (
  id          BIGSERIAL PRIMARY KEY,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  state       TEXT NOT NULL,        -- loaded | never_loaded | refresh_failed
  armed       INTEGER,              -- NULL = never successfully read (never 0)
  rejected    INTEGER,              -- rows read but NOT armed
  duplicates  INTEGER,              -- harmless duplicate spellings
  loaded_at   TIMESTAMPTZ,          -- NULL = the list has NEVER been read
  detail      TEXT                  -- 'startup' | 'recovered' | the error text
);
CREATE INDEX IF NOT EXISTS idx_syslog_indicator_state_time ON syslog_indicator_state (recorded_at DESC);

-- ⛔ log_class: the event's kind, computed ONCE at ingest instead of being
-- re-derived by every query. Added 2026-09-08 after measuring the alternative:
-- the VPN and threat dashboards were matching `message LIKE '%subtype="vpn"%'`
-- against the raw table, which cost 2.5s at 4M rows and would have been ~400s
-- at the 7-day steady state of ~650M. This is the same fix LogVault applied to
-- its `srcip` column for the same reason.
-- Values seen live: traffic, threat, vpn, utm, system, event. NULL = the vendor
-- payload did not identify a kind; never guessed.
ALTER TABLE syslog_events ADD COLUMN IF NOT EXISTS log_class TEXT;

-- PARTIAL index: 'traffic' is ~97% of all events and is never selected BY
-- class (the traffic widgets read the rollup), so indexing it would be pure
-- write cost for no read. Everything interesting is in the long tail.
CREATE INDEX IF NOT EXISTS idx_syslog_events_class
  ON syslog_events (log_class, received_at DESC)
  WHERE log_class IS NOT NULL AND log_class <> 'traffic';

-- log_class also joins the hourly rollup, so threat/VPN COUNTS come from the
-- aggregate and only per-event DETAIL touches the raw table.
ALTER TABLE syslog_rollup_hourly ADD COLUMN IF NOT EXISTS log_class TEXT;

-- The unique key must include the new grouping column or two different classes
-- in the same hour would collide onto one row and the second would be lost.
-- Drop-and-recreate is safe: the rollup is derived data, rebuilt from raw by
-- the next sweep.
ALTER TABLE syslog_rollup_hourly DROP CONSTRAINT IF EXISTS uq_syslog_rollup_hourly;
ALTER TABLE syslog_rollup_hourly
  ADD CONSTRAINT uq_syslog_rollup_hourly UNIQUE NULLS NOT DISTINCT
    (bucket_hour, source_ip, device_id, vendor, action, severity, log_class);

-- ⛔ syslog_rule_hits_daily -> HOURLY buckets (2026-09-08, same day it shipped).
--
-- The daily version was WRONG and the collector caught it within a minute of
-- going live: "duplicate key value violates unique constraint
-- uq_syslog_rule_hits_daily". The recompute window is a [from, to) TIMESTAMP
-- range, but the DELETE cast it to dates and used a half-open DAY range, so the
-- final partial day the INSERT wrote was never deleted first. Every rerun then
-- collided with itself.
--
-- Casting the DELETE to cover that last day would have been worse: it would
-- wipe a whole day's rollup while the INSERT only rebuilds the slice inside the
-- window, silently UNDER-counting the current day. The honest fix is to give
-- this rollup the SAME hourly window semantics as syslog_rollup_hourly, which
-- is already proven correct, and aggregate to days at READ time instead.
--
-- Cardinality is fine: rules x actions x devices x 24h is ~85k rows/day for
-- this fleet. Dropped and recreated rather than migrated -- it is derived data,
-- fully rebuilt by the next sweep.
DROP TABLE IF EXISTS syslog_rule_hits_daily;

CREATE TABLE IF NOT EXISTS syslog_rule_hits_hourly (
  id             BIGSERIAL PRIMARY KEY,
  bucket_hour    TIMESTAMPTZ NOT NULL,
  device_id      UUID REFERENCES devices(id) ON DELETE CASCADE,
  -- ⛔ source_ip HERE IS THE FIREWALL THAT SENT THE LOG, NOT THE SESSION SOURCE.
  --
  -- rollup_src (lib/syslog/rollups.js) carries BOTH columns and they are
  -- different facts: `source_ip` is the syslog frame's sender, `src_ip` is the
  -- parsed traffic source. TALKER_INSERT groups by src_ip; RULE_INSERT groups
  -- by source_ip. Measured over 7 days on the live fleet:
  --
  --     syslog_talker_hourly      77,416 distinct src_ip
  --     syslog_rule_hits_hourly       20 distinct source_ip  (~one per device)
  --
  -- So this column is effectively redundant with device_id, and the name is the
  -- trap: it reads like the host that used the rule. Nothing consuming this
  -- table today is wrong -- ruleHitCorrelation.js groups by RULE identity, so
  -- hit totals are correct -- but any future feature asking "which hosts used
  -- this rule" will find 20 gateway addresses and believe them. There is no
  -- per-session source in this rollup, and no rollup carries both flow
  -- endpoints at all (see .ai-codex/application-view-plan.md section 4).
  source_ip      INET NOT NULL,
  vendor         TEXT,
  rule_id        TEXT,
  rule_uuid      TEXT,
  rule_name      TEXT,
  action         TEXT,
  hit_count      BIGINT NOT NULL DEFAULT 0,
  bytes_sent     BIGINT,
  bytes_received BIGINT,
  first_seen_at  TIMESTAMPTZ,
  last_seen_at   TIMESTAMPTZ,
  CONSTRAINT uq_syslog_rule_hits_hourly UNIQUE NULLS NOT DISTINCT
    (bucket_hour, device_id, source_ip, vendor, rule_id, rule_uuid, rule_name, action)
);
CREATE INDEX IF NOT EXISTS idx_syslog_rule_hits_hour ON syslog_rule_hits_hourly (bucket_hour DESC);
CREATE INDEX IF NOT EXISTS idx_syslog_rule_hits_device ON syslog_rule_hits_hourly (device_id, bucket_hour DESC);

-- ⛔ bytes_summable (2026-09-08): is this row's byte count safe to SUM?
--
-- Discovered while building the traffic widgets, before any of them shipped.
-- Naively summing bytes_sent gave TSR_EKM 50,565 GB in two hours -- 55 Gbps,
-- impossible. Two different causes:
--
--   FortiOS logs a long-lived session REPEATEDLY with a CUMULATIVE counter.
--   The same SMB session (TSR-To-IDC -> internal5) appeared as 671.3, 672.2,
--   673.0, 673.8 and 674.6 GB in consecutive events. Summing counts the same
--   bytes over and over: 87.6 Gbps implied across the fleet.
--
--   FortiOS event/vpn rows carry the IPsec tunnel's LIFETIME totals -- a
--   single event reported 3.7 TB. Those are already log_class='vpn', so
--   restricting to traffic excludes them, but the same trap applies.
--
--   PAN-OS logs a session ONCE at close (subtype 'end') with its final
--   totals. Those are non-overlapping: 578,836 sessions -> 84.4 GB -> 0.75
--   Gbps implied, which is plausible for this fleet.
--
-- So bytes are summable for PAN-OS session-close rows and NOT for FortiOS.
-- The flag is computed at ingest from what the parser already knows, and the
-- rollups aggregate bytes only where it is true. A device whose bytes cannot
-- be summed reports NULL -- "unmeasurable" -- never a confident wrong total.
-- Same tri-state rule as hit_count, applied to traffic volume.
ALTER TABLE syslog_events ADD COLUMN IF NOT EXISTS bytes_summable BOOLEAN NOT NULL DEFAULT false;

-- ===========================================================================
-- Phase 8b — detail rollups for the traffic dashboards (added 2026-09-08)
-- ===========================================================================
-- Three NARROW tables rather than extra dimensions on syslog_rollup_hourly.
-- LogVault's schema carries the same warning and the same shape: crossing a
-- high-cardinality key (a host, an application) with the full severity/action/
-- vendor dimension set explodes row counts for no benefit, because these
-- widgets only ever need a total per key.
--
-- ⛔ These have their OWN, SHORTER retention (SYSLOG_DETAIL_RETENTION_DAYS,
-- default 30) unlike syslog_rollup_hourly and syslog_rule_hits_hourly, which
-- are permanent. Measured cardinality over 10 minutes on this fleet: 5,717
-- distinct source hosts, 15,546 destinations, 986 applications. Sources and
-- applications are bounded by the size of the estate; DESTINATIONS are not --
-- they are mostly internet addresses with an unbounded long tail, which is why
-- only BLOCKED destinations are stored (see the third table).
--
-- ⛔ Byte columns are populated only from rows where bytes_summable is true.
-- NULL means "this device's counters cannot be summed", never zero traffic.

-- Per-source-host hourly totals. Bounded by the number of hosts in the estate.
CREATE TABLE IF NOT EXISTS syslog_talker_hourly (
  id             BIGSERIAL PRIMARY KEY,
  bucket_hour    TIMESTAMPTZ NOT NULL,
  device_id      UUID REFERENCES devices(id) ON DELETE CASCADE,
  src_ip         INET NOT NULL,
  event_count    BIGINT NOT NULL DEFAULT 0,
  denied_count   BIGINT NOT NULL DEFAULT 0,
  bytes_sent     BIGINT,
  bytes_received BIGINT,
  CONSTRAINT uq_syslog_talker_hourly UNIQUE NULLS NOT DISTINCT
    (bucket_hour, device_id, src_ip)
);
CREATE INDEX IF NOT EXISTS idx_syslog_talker_hour ON syslog_talker_hourly (bucket_hour DESC);

-- Per-application/protocol hourly totals. This is the closest equivalent to
-- Firewall Analyzer's protocol-group traffic chart.
CREATE TABLE IF NOT EXISTS syslog_app_hourly (
  id             BIGSERIAL PRIMARY KEY,
  bucket_hour    TIMESTAMPTZ NOT NULL,
  device_id      UUID REFERENCES devices(id) ON DELETE CASCADE,
  application    TEXT,
  protocol       TEXT,
  event_count    BIGINT NOT NULL DEFAULT 0,
  bytes_sent     BIGINT,
  bytes_received BIGINT,
  CONSTRAINT uq_syslog_app_hourly UNIQUE NULLS NOT DISTINCT
    (bucket_hour, device_id, application, protocol)
);
CREATE INDEX IF NOT EXISTS idx_syslog_app_hour ON syslog_app_hourly (bucket_hour DESC);

-- BLOCKED destinations only. ⛔ Deliberately not "all destinations": the full
-- set is unbounded internet addresses, whereas what was DENIED is both bounded
-- and the question actually worth asking. Storing everything would have made
-- this the largest table in the database to answer a question nobody asks.
CREATE TABLE IF NOT EXISTS syslog_blocked_dst_hourly (
  id           BIGSERIAL PRIMARY KEY,
  bucket_hour  TIMESTAMPTZ NOT NULL,
  device_id    UUID REFERENCES devices(id) ON DELETE CASCADE,
  dst_ip       INET NOT NULL,
  dst_port     INTEGER,
  protocol     TEXT,
  event_count  BIGINT NOT NULL DEFAULT 0,
  CONSTRAINT uq_syslog_blocked_dst_hourly UNIQUE NULLS NOT DISTINCT
    (bucket_hour, device_id, dst_ip, dst_port, protocol)
);
CREATE INDEX IF NOT EXISTS idx_syslog_blocked_dst_hour ON syslog_blocked_dst_hourly (bucket_hour DESC);

-- ===========================================================================
-- Internet Exposure — traffic addressed TO a device's own published addresses
-- ===========================================================================
-- Answers "was this exposed service actually reached", for lib/engines/
-- exposureQuery.js and lib/engines/logHit.js.
--
-- ⛔ THIS TABLE EXISTS FOR ONE REASON: the equivalent question asked against
-- raw syslog_events takes OVER TWO MINUTES for a single device over a single
-- day (measured 2026-09-08). The (device_id, received_at) index cannot help a
-- dst_ip predicate, so the scan reads the whole device-day. Both callers are
-- unusable without this.
--
-- ⛔ Cardinality is bounded ON PURPOSE by the WHERE clause in rollups.js:
-- only destinations that are one of the device's OWN interface addresses or a
-- destination-NAT published address (~300 rows fleet-wide) are aggregated.
-- Rolling up every destination would be unbounded internet addressing --
-- the same reasoning as syslog_blocked_dst_hourly above.
--
-- `allowed` and `public_source` are separate booleans rather than a filter so
-- a blocked probe and an internal admin session stay VISIBLE and countable,
-- distinct from a genuine internet-sourced session. Collapsing them would
-- throw away the distinction the exposure severity depends on.
CREATE TABLE IF NOT EXISTS syslog_device_inbound_hourly (
  id               BIGSERIAL PRIMARY KEY,
  bucket_hour      TIMESTAMPTZ NOT NULL,
  device_id        UUID REFERENCES devices(id) ON DELETE CASCADE,
  dst_ip           INET NOT NULL,
  dst_port         INTEGER,
  protocol         TEXT,
  allowed          BOOLEAN,
  public_source    BOOLEAN,
  event_count      BIGINT NOT NULL DEFAULT 0,
  distinct_sources INTEGER NOT NULL DEFAULT 0,
  last_seen_at     TIMESTAMPTZ,
  CONSTRAINT uq_syslog_device_inbound_hourly UNIQUE NULLS NOT DISTINCT
    (bucket_hour, device_id, dst_ip, dst_port, protocol, allowed, public_source)
);
CREATE INDEX IF NOT EXISTS idx_syslog_device_inbound_hour
  ON syslog_device_inbound_hourly (bucket_hour DESC);
CREATE INDEX IF NOT EXISTS idx_syslog_device_inbound_dev
  ON syslog_device_inbound_hourly (device_id, bucket_hour DESC);

-- ===========================================================================
-- Phase 8b — country / user / URL-category rollups (added 2026-09-08)
-- ===========================================================================
-- Same NARROW shape and same 30-day retention as the three above
-- (SYSLOG_DETAIL_RETENTION_DAYS, trimmed by rollups.js's trimDetailRollups).
--
-- ⛔ These three exist as rollups, while the ATTACK/THREAT reports read
-- syslog_events directly, and that split is deliberate: threat events are 1.31%
-- of the stream (~70k/hour, measured) and are covered by the partial
-- idx_syslog_events_class index, so a raw read is cheap AND keeps the
-- per-event attacker/target detail an aggregate would destroy. Country, user
-- and URL category span the other 98% and would be a full scan every time.
--
-- Cardinality is bounded and small: ~200 countries, a few thousand users, ~100
-- URL categories. None of them needs the guard syslog_blocked_dst_hourly needed.

-- ⛔ Countries are stored EXACTLY as the device reported them, which includes
-- FortiOS's "Reserved" and PAN-OS's literal "192.168.0.0-192.168.255.255" for
-- private space. Those are real answers about internal traffic, not missing
-- ones; the read layer groups them under "Internal" for display and never
-- rewrites what is stored.
CREATE TABLE IF NOT EXISTS syslog_country_hourly (
  id             BIGSERIAL PRIMARY KEY,
  bucket_hour    TIMESTAMPTZ NOT NULL,
  device_id      UUID REFERENCES devices(id) ON DELETE CASCADE,
  dst_country    TEXT,
  event_count    BIGINT NOT NULL DEFAULT 0,
  denied_count   BIGINT NOT NULL DEFAULT 0,
  bytes_sent     BIGINT,
  bytes_received BIGINT,
  CONSTRAINT uq_syslog_country_hourly UNIQUE NULLS NOT DISTINCT
    (bucket_hour, device_id, dst_country)
);
CREATE INDEX IF NOT EXISTS idx_syslog_country_hour ON syslog_country_hourly (bucket_hour DESC);

-- Per-user traffic. Populated only where the firewall actually resolves an
-- identity (PAN-OS User-ID, FortiOS authenticated sessions) — measured at a
-- small fraction of events, which is a coverage fact the widget states rather
-- than hiding.
CREATE TABLE IF NOT EXISTS syslog_user_hourly (
  id             BIGSERIAL PRIMARY KEY,
  bucket_hour    TIMESTAMPTZ NOT NULL,
  device_id      UUID REFERENCES devices(id) ON DELETE CASCADE,
  src_user       TEXT NOT NULL,
  event_count    BIGINT NOT NULL DEFAULT 0,
  denied_count   BIGINT NOT NULL DEFAULT 0,
  bytes_sent     BIGINT,
  bytes_received BIGINT,
  CONSTRAINT uq_syslog_user_hourly UNIQUE NULLS NOT DISTINCT
    (bucket_hour, device_id, src_user)
);
CREATE INDEX IF NOT EXISTS idx_syslog_user_hour ON syslog_user_hourly (bucket_hour DESC);

-- URL / application category as the firewall classified it.
CREATE TABLE IF NOT EXISTS syslog_urlcat_hourly (
  id           BIGSERIAL PRIMARY KEY,
  bucket_hour  TIMESTAMPTZ NOT NULL,
  device_id    UUID REFERENCES devices(id) ON DELETE CASCADE,
  url_category TEXT NOT NULL,
  event_count  BIGINT NOT NULL DEFAULT 0,
  denied_count BIGINT NOT NULL DEFAULT 0,
  CONSTRAINT uq_syslog_urlcat_hourly UNIQUE NULLS NOT DISTINCT
    (bucket_hour, device_id, url_category)
);
CREATE INDEX IF NOT EXISTS idx_syslog_urlcat_hour ON syslog_urlcat_hourly (bucket_hour DESC);

-- Threat reporting reads syslog_events through this index. threat_name is the
-- grouping key for "Top Threats"; the partial class index already narrows to
-- the 1.3% of rows that are not traffic.
CREATE INDEX IF NOT EXISTS idx_syslog_events_threat
  ON syslog_events (threat_name, received_at DESC)
  WHERE threat_name IS NOT NULL;

-- ⛔ log_class on syslog_user_hourly (2026-09-08). Without it the VPN tab had
-- to answer "how many named users on VPN" by scanning syslog_events, which
-- measured 17.8 SECONDS cold: ~35,000 VPN rows scattered across a 26 GB daily
-- partition, never still in cache because the ingest evicts them long before
-- anyone opens the page. Every other figure on that tab already came from a
-- rollup in milliseconds; this was the last raw scan and it dominated the
-- whole page load.
--
-- Cardinality cost is small: a user appears in only the one or two classes
-- they generate, so this multiplies a few hundred rows, not millions.
ALTER TABLE syslog_user_hourly ADD COLUMN IF NOT EXISTS log_class TEXT;

-- The unique key MUST include the new grouping column or two classes for the
-- same user in the same hour collide onto one row and the second is lost.
-- Safe to drop and recreate: this is derived data, rebuilt from raw by the
-- next sweep. Same treatment log_class already got on syslog_rollup_hourly.
ALTER TABLE syslog_user_hourly DROP CONSTRAINT IF EXISTS uq_syslog_user_hourly;
ALTER TABLE syslog_user_hourly ADD CONSTRAINT uq_syslog_user_hourly
  UNIQUE NULLS NOT DISTINCT (bucket_hour, device_id, src_user, log_class);

-- Answers "named users on VPN" straight from the rollup.
CREATE INDEX IF NOT EXISTS idx_syslog_user_hourly_class
  ON syslog_user_hourly (log_class, bucket_hour DESC);

-- ===========================================================================
-- Phase 8c — syslog-discovered senders (added 2026-09-09)
-- ===========================================================================
-- Firewalls sending syslog from an address that matches no `devices` row. The
-- collector already stores those events with device_id NULL, deliberately; this
-- surfaces the SENDERS so an operator can review them and, if they are real,
-- promote them into the managed inventory by supplying credentials.
--
-- ⛔ THEIR OWN TABLE, NEVER A STATUS COLUMN ON `devices`. Three reasons, each
-- load-bearing:
--
--  1. `devices` is NOT NULL on name/vendor/mgmt_method with defaults of
--     'forcepoint'/'smc'. Parking a half-known sender there would ASSERT a
--     vendor and an access method as facts. Measured live: 2 of 8 senders have
--     no detectable vendor at all, and a third read 0% vendor for a full hour
--     despite being Palo Alto (its log format is one the parser does not yet
--     recognise). That is the fabricated-value pattern at the INSERT.
--  2. `WHERE active = true` guards ~28 query sites, but the fleet inventory
--     table and GET /api/devices do NOT filter on it. An `active=false`
--     discovered row would still appear in the inventory and still be
--     Collect-Now-able.
--  3. Once a row exists in `devices`, refreshDeviceMap() attributes that
--     sender's syslog to it within 5 minutes — giving a device with zero rules,
--     zero configs and zero versions a real event stream, which is exactly the
--     empty-denominator shape that corrupts fleet metrics.
--
-- ⛔ Every column here is an OBSERVATION or an operator DECISION. A field the
-- sender did not supply stays NULL.
CREATE TABLE IF NOT EXISTS discovered_devices (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  source_ip          INET NOT NULL UNIQUE,        -- the only always-known fact
  observed_vendor    TEXT,                        -- NULL = never identified
  observed_hostname  TEXT,                        -- the device's own reported name
  observed_serial    TEXT,
  vendor_conflict    BOOLEAN NOT NULL DEFAULT false,  -- >1 vendor: a relay, not a device
  hostname_conflict  BOOLEAN NOT NULL DEFAULT false,  -- >1 hostname: shared/NAT'd address
  first_seen_at      TIMESTAMPTZ NOT NULL,        -- hour granularity (from the rollup)
  last_seen_at       TIMESTAMPTZ NOT NULL,
  observed_hours     INTEGER NOT NULL,            -- the anti-stray-packet evidence
  event_count        BIGINT NOT NULL,
  status             TEXT NOT NULL DEFAULT 'new', -- new|ignored|promoted|linked
  promoted_device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
  linked_device_id   UUID REFERENCES devices(id) ON DELETE SET NULL,
  decision_note      TEXT,
  decided_by         TEXT,                        -- from the session, never the client
  decided_at         TIMESTAMPTZ,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_discovered_devices_status    ON discovered_devices(status);
CREATE INDEX IF NOT EXISTS idx_discovered_devices_last_seen ON discovered_devices(last_seen_at DESC);

-- Additional syslog source addresses belonging to an ALREADY-MANAGED device.
--
-- ⛔ THIS IS WHY THE FEATURE IS NOT "AUTO-ADD EVERY UNKNOWN SENDER". Measured
-- live: 5 of 8 unmatched senders are HA PASSIVE PEERS whose addresses SecVault
-- already holds in device_ha_status.peer_mgmt_ip, confirmed independently by
-- peer_serial. Auto-adding them would have created five duplicate firewalls on
-- the first run.
--
-- ⛔ A peer address must NEVER be written into devices.mgmt_ip — that column is
-- what every adapter opens SSH/HTTPS to, and pointing it at a passive unit
-- breaks collection on a working device.
CREATE TABLE IF NOT EXISTS device_syslog_sources (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id   UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  source_ip   INET NOT NULL UNIQUE,   -- one address belongs to one device
  note        TEXT,
  created_by  TEXT,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_device_syslog_sources_device_id
  ON device_syslog_sources(device_id);

-- ===========================================================================
-- VPN login locations (added 2026-09-09)
-- ===========================================================================
-- Where VPN logins come from, and which ones failed. Answers the "geoip / map"
-- question with a ranked country view rather than a world map: ~21 countries,
-- recharts has no geographic component, and a map cannot show the
-- success/failure ratio per country that is the actual question.
--
-- ⛔ A ROLLUP IS MANDATORY. The equivalent question against raw syslog_events
-- was measured at 85.6 SECONDS for a 24h window — the log_class index finds the
-- rows, but they are ~84k needles scattered across a 26 GB daily partition, so
-- it costs 38,502 cold random reads. The index does not save you.
--
-- ⛔ `usernames` is an ARRAY, not a distinct-count, and that is deliberate:
-- COUNT(DISTINCT) is NOT additive across hours, so summing 24 hourly counts to
-- answer "how many usernames did this address try today" over-counts badly.
-- The attack rule needs a window-wide distinct, so the set must be retained.
-- Capped, with usernames_truncated set when clipped, so a capped list can never
-- read as a complete one.
CREATE TABLE IF NOT EXISTS syslog_vpn_auth_hourly (
  id                  BIGSERIAL PRIMARY KEY,
  bucket_hour         TIMESTAMPTZ NOT NULL,
  device_id           UUID REFERENCES devices(id) ON DELETE CASCADE,
  vendor              TEXT,
  src_country         TEXT,      -- the vendor's own word, verbatim
  src_ip              INET,
  auth_outcome        TEXT,      -- 'success' | 'failure' -- never NULL here
  event_count         BIGINT NOT NULL DEFAULT 0,
  usernames           TEXT[],
  usernames_truncated BOOLEAN NOT NULL DEFAULT false,
  first_seen_at       TIMESTAMPTZ,
  last_seen_at        TIMESTAMPTZ,
  -- NULLS NOT DISTINCT because src_country, src_ip and device_id are all
  -- honestly nullable; without it every sweep inserts duplicates.
  CONSTRAINT uq_syslog_vpn_auth_hourly UNIQUE NULLS NOT DISTINCT
    (bucket_hour, device_id, vendor, src_country, src_ip, auth_outcome)
);
CREATE INDEX IF NOT EXISTS idx_syslog_vpn_auth_hour
  ON syslog_vpn_auth_hourly (bucket_hour DESC);

-- ─────────────────────────────────────────
-- SAVED VIEWS (2026-09-09, UI redesign Phase 3)
-- ─────────────────────────────────────────

-- A named filter + column + sort state for one table, so an operator stops
-- rebuilding "internet-facing Fortinets awaiting a patch window" by hand every
-- morning. This is the feature that turns a table into a workflow, and its
-- absence is a common reason a technical evaluation stalls.
--
-- ⛔ `query` stores the URL QUERY STRING, not a parsed filter structure. This
-- app already encodes every table's filter/sort/page state in the URL (that is
-- why a view can be pasted into a ticket at all), so the query string IS the
-- state. Storing a parsed shape instead would mean this table needs a
-- migration every time a page adds a filter, and would silently drop any
-- parameter the parser did not know about -- a saved view that quietly returns
-- a DIFFERENT set of rows than the one that was saved is worse than no saved
-- views, on a security product.
--
-- `scope` is the table the view belongs to ('devices', 'rules', 'cve', ...).
-- It is deliberately a free TEXT rather than an enum: a new page must not
-- require a migration, and an unknown scope simply never matches a list.
CREATE TABLE IF NOT EXISTS saved_views (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scope      TEXT NOT NULL,
  name       TEXT NOT NULL,
  query      TEXT NOT NULL,
  -- Shared views are visible to every user; only the owner may edit or delete.
  -- One user today, but this is the shape an evaluator asks about.
  shared     BOOLEAN NOT NULL DEFAULT false,
  is_default BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT uq_saved_views_name UNIQUE (user_id, scope, name)
);

-- One default per user per scope, enforced by the DATABASE rather than by app
-- logic -- same reasoning as device_configs.is_baseline's partial unique index.
-- Setting a new default must CLEAR the old one first.
CREATE UNIQUE INDEX IF NOT EXISTS uq_saved_views_one_default
  ON saved_views (user_id, scope) WHERE is_default;

CREATE INDEX IF NOT EXISTS idx_saved_views_lookup
  ON saved_views (scope, user_id);

-- Hourly THREAT aggregates (2026-09-09). Feeds every widget on the dashboard
-- Security tab.
--
-- ⛔ WHY THIS EXISTS, given rollup_src deliberately excludes threat columns.
-- That exclusion said threat events are ~1.3% of the stream and can be read
-- straight from syslog_events through their own partial index. Measured on the
-- live fleet, one hour of threat events is 59,129 rows and reads in 256 ms —
-- so the reasoning held for an hour and broke for a day. The Security tab asks
-- for 24 HOURS across SIX widgets: ~1.4M raw rows scanned six times per page
-- load, and the page became visibly slow.
--
-- ⛔ This is populated by its OWN pass reading syslog_events directly, NOT from
-- rollup_src. Adding threat_name/threat_severity to that temp table would copy
-- two more columns for all ~10M rows in the window to serve the 1.3% that are
-- threats. Reading the threat rows through their own index instead costs one
-- extra 256 ms scan per hour swept.
--
-- ⛔ dst_ip is IN THE GRAIN on purpose, and it is what makes the rollup usable.
-- "Top Attackers" reports distinct TARGETS per source, and a per-hour
-- COUNT(DISTINCT) is not additive across hours — summing 24 of them
-- over-counts. With dst_ip as a grouping key, count(DISTINCT dst_ip) over the
-- rollup is exact for any window. Measured cost of that choice: 5,058 rows per
-- hour versus 1,555 without dst_ip. Worth it.
CREATE TABLE IF NOT EXISTS syslog_threat_hourly (
  id              BIGSERIAL PRIMARY KEY,
  bucket_hour     TIMESTAMPTZ NOT NULL,
  device_id       UUID REFERENCES devices(id) ON DELETE CASCADE,
  src_ip          INET,
  dst_ip          INET,
  threat_name     TEXT,
  threat_severity TEXT,     -- the vendor's own word, verbatim
  log_subtype     TEXT,     -- measured: adds ZERO extra grain rows, so it is free
  src_country     TEXT,
  event_count     BIGINT NOT NULL DEFAULT 0,
  first_seen_at   TIMESTAMPTZ,
  last_seen_at    TIMESTAMPTZ,
  -- NULLS NOT DISTINCT because every dimension here is honestly nullable (a
  -- vendor may report a threat with no source, no name or no country). Without
  -- it NULLs compare unequal and every sweep inserts duplicates instead of
  -- replacing the bucket.
  CONSTRAINT uq_syslog_threat_hourly UNIQUE NULLS NOT DISTINCT
    (bucket_hour, device_id, src_ip, dst_ip, threat_name, threat_severity, src_country, log_subtype)
);
CREATE INDEX IF NOT EXISTS idx_syslog_threat_hour
  ON syslog_threat_hourly (bucket_hour DESC);
CREATE INDEX IF NOT EXISTS idx_syslog_threat_src
  ON syslog_threat_hourly (src_ip, bucket_hour DESC);

-- ─────────────────────────────────────────
-- RULE CHANGE REQUESTS (Tier 1, v2.93.0)
-- ─────────────────────────────────────────

-- The cleanup loop: an operator selects unused/redundant findings, exports them
-- as a change request for whoever edits the firewall, and SecVault later
-- verifies against the collected ruleset whether the rules actually went.
--
-- ⛔ THE VERIFY HALF IS THE POINT. Anyone can list unused rules; ManageEngine
-- Firewall Analyzer does. What SecVault can do and FWA cannot is close the
-- loop, because it already re-collects the ruleset and can say whether the
-- change was actually made. Do not let this degrade into an export button.
CREATE TABLE IF NOT EXISTS rule_change_requests (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id     UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  title         TEXT NOT NULL,
  -- draft -> submitted -> (verified | partial) ; abandoned from anywhere.
  -- ⛔ There is no 'done' the operator can set by hand. A request becomes
  -- verified because the RULESET says so, never because someone ticked a box —
  -- the whole value of this feature is that the claim is measured.
  status        TEXT NOT NULL DEFAULT 'draft',
  note          TEXT,
  created_by    TEXT,
  -- Why it was abandoned. Deliberately NOT written into note: note is the
  -- INSTRUCTION for whoever edits the firewall, and an abandoned request is
  -- still useful only as a record of what was asked for.
  abandon_reason TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  submitted_at  TIMESTAMPTZ,
  verified_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_rcr_device ON rule_change_requests (device_id, created_at DESC);

-- ── Approval step and non-deletion request types (v2.225.0) ──────────────
--
-- ⛔ APPROVAL GATES SUBMISSION. IT CAN NEVER PRODUCE A `verified`. The whole
-- value of this feature is that `verified` is MEASURED -- a later
-- firewall_rules pull no longer contains the rules -- and the table's own
-- comment above says there is no 'done' an operator can set by hand. An
-- approval is a human saying "go ahead and make this change"; it is not
-- evidence the change was made. If anyone ever lets an approval advance a
-- request past `submitted`, this product stops being able to make the one
-- claim its competition cannot.
--
-- ⛔ `not_required` IS THE DEFAULT, AND THAT ASYMMETRY IS DELIBERATE. Every
-- request on every deployed server today was raised and submitted with no
-- approval step in existence, so defaulting to `pending` would retroactively
-- mark the entire existing history as awaiting an approval nobody can give
-- for changes that already happened. Same call ldap_role_mappings makes
-- between "no mappings configured" and "no mapping matched": an empty/absent
-- value means the feature was never switched on, not that the check failed.
-- Requiring approval is an explicit per-request choice (or a future
-- installation setting), never a silent upgrade.
ALTER TABLE rule_change_requests
  ADD COLUMN IF NOT EXISTS approval_state TEXT NOT NULL DEFAULT 'not_required';
ALTER TABLE rule_change_requests ADD COLUMN IF NOT EXISTS approved_by TEXT;
ALTER TABLE rule_change_requests ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ;
-- Why an approver said no. Kept separate from both `note` (the INSTRUCTION for
-- whoever edits the firewall) and `abandon_reason` (why the request was
-- dropped) -- a rejected request may well be re-raised with a better
-- justification, and collapsing the three would lose which of them happened.
ALTER TABLE rule_change_requests ADD COLUMN IF NOT EXISTS rejected_reason TEXT;
-- ⛔ CHECK added separately from the column so this is re-runnable on a server
-- that already has the column: ADD CONSTRAINT has no IF NOT EXISTS, so it is
-- guarded by a catalogue lookup. An invalid state must not be storable --
-- `approval_state` decides whether a change request can be submitted at all.
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'rule_change_requests_approval_state_chk'
  ) THEN
    ALTER TABLE rule_change_requests
      ADD CONSTRAINT rule_change_requests_approval_state_chk
      CHECK (approval_state IN ('not_required', 'pending', 'approved', 'rejected'));
  END IF;
END $$;

-- What KIND of change is being asked for.
--
-- ⛔ DEFAULT 'rule_deletion' NAMES THE EXISTING BEHAVIOUR RATHER THAN CHANGING
-- IT. Every row that exists today is a deletion request, because that is the
-- only kind the engine could build; stamping them as such is a label on a
-- fact, not a migration.
--
-- ⛔ AND THE VERIFIER IS NOT GENERALISED BY THIS COLUMN. Deletion is verified
-- by ABSENCE from the re-collected ruleset, which is a complete and checkable
-- claim. A modification or an addition is NOT verifiable that way -- the rule
-- is present either way and the question is whether its CONTENT matches what
-- was asked for. Those types therefore reach `submitted` and stop there,
-- carrying `verification: 'not_supported'` rather than a plausible verdict.
-- Pointing the existing verifier at config_diffs to cover them is explicitly
-- refused in .ai-codex/roadmap.md.
ALTER TABLE rule_change_requests
  ADD COLUMN IF NOT EXISTS request_type TEXT NOT NULL DEFAULT 'rule_deletion';
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'rule_change_requests_request_type_chk'
  ) THEN
    ALTER TABLE rule_change_requests
      ADD CONSTRAINT rule_change_requests_request_type_chk
      CHECK (request_type IN ('rule_deletion', 'rule_modification', 'rule_addition', 'object_change'));
  END IF;
END $$;


-- One row per rule in the request.
--
-- ⛔ THE EVIDENCE IS SNAPSHOT AT REQUEST TIME, not read back later. A rule
-- proposed for deletion because its hit count was a MEASURED ZERO must carry
-- that fact forever: the next pull may find hits, and the request must still
-- show what it was justified by. Re-deriving it later would quietly rewrite the
-- reason a change was asked for.
--
-- ⛔ hit_count_at_request is TRI-STATE and NULL means NOT MEASURED. A rule whose
-- hit count is unmeasured must never enter a request at all (enforced in
-- lib/engines/ruleChangeRequests.js) — "we cannot tell whether this rule is
-- used" is not a reason to delete it. 164 of 1,716 rules are in that state.
CREATE TABLE IF NOT EXISTS rule_change_request_items (
  id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  request_id           UUID NOT NULL REFERENCES rule_change_requests(id) ON DELETE CASCADE,
  rule_id_vendor       TEXT NOT NULL,
  rule_name            TEXT,
  finding_type         TEXT NOT NULL,
  hit_count_at_request BIGINT,
  evidence             JSONB,
  -- pending -> removed | still_present | unverifiable
  -- ⛔ 'unverifiable' is NOT a failure and NOT 'still_present'. It means no
  -- rules pull has succeeded for this device since the request was submitted,
  -- so nothing can be concluded. Collapsing it into still_present would report
  -- our own collection gap as the operator's inaction.
  outcome              TEXT NOT NULL DEFAULT 'pending',
  verified_at          TIMESTAMPTZ,
  UNIQUE (request_id, rule_id_vendor)
);
CREATE INDEX IF NOT EXISTS idx_rcri_request ON rule_change_request_items (request_id);

-- For a non-deletion request: what the operator is asking for, in their own
-- words, per item. NULL on a deletion request, where the ask is the absence.
ALTER TABLE rule_change_request_items
  ADD COLUMN IF NOT EXISTS requested_change TEXT;

-- ⛔ Verification needs to know a RULES pull succeeded, which
-- devices.last_collected_at cannot tell it: that column is stamped when ANY
-- capability succeeded (version, config, interfaces...), so a device whose rule
-- pull failed for a week still looks freshly collected. Stamped by
-- collectAndStore ONLY when getRules() returned successfully.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS last_rules_collected_at TIMESTAMPTZ;

-- ⛔ Column changes need an explicit ALTER: CREATE TABLE IF NOT EXISTS
-- guards table creation only, so an already-deployed server keeps the old
-- shape forever without these.
ALTER TABLE advisories ADD COLUMN IF NOT EXISTS matchability TEXT;
CREATE INDEX IF NOT EXISTS idx_advisories_matchability
  ON advisories (matchability) WHERE matchability IS DISTINCT FROM 'matched';

-- ⛔ Making log_hit nullable is what makes "not measured" storable at all.
-- Dropping the DEFAULT matters as much as dropping NOT NULL: with the
-- default still in place a new row would be born `false` and the engine's
-- skip would still be unrepresentable.
-- Existing `false` rows are LEFT AS THEY ARE. They cannot be reclassified
-- after the fact — nothing recorded which of them were measured — and
-- rewriting them all to NULL would discard real measurements alongside the
-- fabricated ones. They correct themselves on the next [log-hit] run.
ALTER TABLE device_cve_assessments ALTER COLUMN log_hit DROP NOT NULL;
ALTER TABLE device_cve_assessments ALTER COLUMN log_hit DROP DEFAULT;

-- ─────────────────────────────────────────
-- BACKGROUND JOBS (v2.94.0)
-- ─────────────────────────────────────────

-- Work that must not run on the request path. Two things forced this:
--
-- 1. Deleting a device rewrites every syslog row it owns (3.35M for one live
--    device, across 47 GB of partitions) and holds an exclusive row lock on
--    `devices` the whole time — which the COLLECTOR needs a KEY SHARE lock on
--    to insert any event for that device. So a synchronous delete stalls log
--    ingestion, and the operator sees a dead button for minutes.
-- 2. Collect Now runs getVersion + getRules + getConfig in sequence, each with
--    its own adapter timeout (PAN-OS budgets 120s for getConfig alone).
--
-- ⛔ Jobs are executed by services/engine-worker.js, NOT by the App process.
-- The App may be restarted by a deploy at any moment, and a half-finished
-- delete owned by a dead request is exactly the state nothing can report on.
CREATE TABLE IF NOT EXISTS background_jobs (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  job_type         TEXT NOT NULL,
  device_id        UUID REFERENCES devices(id) ON DELETE SET NULL,
  -- queued -> running -> (succeeded | failed | cancelled)
  -- ⛔ Nothing may set 'succeeded' implicitly. A job that vanished (worker
  -- killed mid-run) is reaped to 'failed' with a reason, never left 'running'
  -- and never assumed to have worked — the same failed-read-as-a-fact rule the
  -- rest of this schema is built on.
  status           TEXT NOT NULL DEFAULT 'queued',
  -- ⛔ TRI-STATE, both nullable. NULL total means "the size is not known yet",
  -- NOT zero — a progress bar that renders unknown as 0/0 reads as "finished".
  progress_current BIGINT,
  progress_total   BIGINT,
  detail           TEXT,
  error            TEXT,
  requested_by     TEXT,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at       TIMESTAMPTZ,
  finished_at      TIMESTAMPTZ
);
-- ⛔ WHEN THE JOB LAST SAID IT WAS ALIVE, which is a different question from
-- when it started, and the reaper was asking the wrong one. `reapStaleJobs`
-- keyed on `started_at`, so a job that is working perfectly well and reporting
-- progress every batch was declared failed at 30 minutes regardless. NULL
-- means it has not reported yet, and the reaper falls back to `started_at` for
-- exactly that case -- never defaulted to now(), which would make an abandoned
-- job look alive for ever.
-- ⛔ Added as its own ALTER because `CREATE TABLE IF NOT EXISTS` guards
-- CREATION only: on every already-deployed server the table exists and the
-- column would otherwise never appear. See CLAUDE.md's Database rules.
ALTER TABLE background_jobs ADD COLUMN IF NOT EXISTS progress_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_background_jobs_pending
  ON background_jobs (created_at) WHERE status IN ('queued', 'running');
CREATE INDEX IF NOT EXISTS idx_background_jobs_device
  ON background_jobs (device_id, created_at DESC);

-- ⛔ At most ONE live job per (type, device). Without this, a double-click
-- enqueues two deletes — which is exactly what happened live on 2026-09-09:
-- the second DELETE queued behind the first and both were doomed. A partial
-- unique index is the guarantee; app-level checks are the convenience.
CREATE UNIQUE INDEX IF NOT EXISTS uq_background_jobs_live
  ON background_jobs (job_type, device_id) WHERE status IN ('queued', 'running');

-- ─────────────────────────────────────────
-- VPN SESSION HISTORY (Phase B, v2.99.0)
-- ─────────────────────────────────────────

-- ⛔ WHY THIS EXISTS. Every VPN poll already returns username, assigned_ip,
-- login_time and client for each connected user — measured live, 180 of 180
-- rows populated — and lib/engines/vpnSessions.js DELETE+reinserts
-- vpn_active_sessions on each poll, so all of it is DISCARDED every
-- VPN_POLL_INTERVAL_MINUTES. Only a bare count survives, in
-- vpn_session_snapshots. Every question an operator actually asks about VPN
-- ("who was connected, when, for how long, from where") was unanswerable not
-- because SecVault could not see it, but because it threw it away.
--
-- vpn_active_sessions keeps its meaning UNCHANGED: exactly who is connected
-- RIGHT NOW. This table is the history beside it.
--
-- ⛔ THE NATURAL KEY IS (device_id, username, login_time), NOT a per-poll row.
-- login_time is the DEVICE'S OWN report of when the session began, so it is
-- stable across polls: the same triple seen in ten consecutive polls is ONE
-- session, upserted ten times, not ten rows. That is the difference between
-- ~180 rows/day and ~8,640, and it is what makes 30-day history affordable.
CREATE TABLE IF NOT EXISTS vpn_sessions (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id      UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  username       TEXT NOT NULL,
  -- The device's own start time. NOT NULL because a row cannot exist without
  -- it — see the unsessionizable note below.
  login_time     TIMESTAMPTZ NOT NULL,
  tunnel_type    TEXT,
  source_ip      TEXT,
  -- ⛔ The join key for Phase C (VPN traffic attribution). A VPN user's
  -- traffic appears in syslog_events under the address the gateway ASSIGNED
  -- them, not their public source_ip, so without retaining this there is no
  -- way to attribute bandwidth, destinations or applications to a person.
  assigned_ip    TEXT,
  client         TEXT,
  gateway        TEXT,
  -- first_seen_at is when SecVault first OBSERVED the session, which is later
  -- than login_time by up to one poll interval. Kept distinct on purpose: one
  -- is the device's fact, the other is ours.
  first_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- ⛔ NULL means STILL CONNECTED AS OF last_seen_at, never "ended at an
  -- unknown time". Set only when a SUCCESSFUL poll no longer lists the
  -- session — a FAILED poll must never end anything, or one unreachable
  -- firewall would fabricate a mass disconnection of every user on it.
  ended_at       TIMESTAMPTZ,
  -- ⛔ POLL RESOLUTION, and this is a real limit that must be surfaced, not
  -- hidden. The START is exact (the device reported it). The END is only known
  -- to within one poll interval, so duration is a LOWER bound with a known
  -- error bar. A session shorter than the poll interval may never be observed
  -- at all — VPN history is a SAMPLE of connections, not a complete register,
  -- and any UI reporting "total connected time" has to say so.
  poll_interval_seconds INTEGER,
  raw            JSONB,
  UNIQUE (device_id, username, login_time)
);
CREATE INDEX IF NOT EXISTS idx_vpn_sessions_device_time
  ON vpn_sessions (device_id, login_time DESC);
CREATE INDEX IF NOT EXISTS idx_vpn_sessions_user_time
  ON vpn_sessions (username, login_time DESC);
-- Partial index for "who is connected now" and for the end-detection sweep.
CREATE INDEX IF NOT EXISTS idx_vpn_sessions_open
  ON vpn_sessions (device_id) WHERE ended_at IS NULL;
-- Phase C joins on the assigned address within a time window.
CREATE INDEX IF NOT EXISTS idx_vpn_sessions_assigned_ip
  ON vpn_sessions (assigned_ip, login_time DESC) WHERE assigned_ip IS NOT NULL;

-- ─────────────────────────────────────────────────────────────────────────────
-- EPSS (FIRST.org Exploit Prediction Scoring System) — added 2026-09-10.
-- Populated by lib/feeds/epss.js, which is ENRICHMENT-ONLY: it may UPDATE an
-- advisory that already exists and may NEVER INSERT one. EPSS covers ~371,000
-- CVEs against this product's ~1,004 advisories, and `advisories.cve_id` is
-- UNIQUE with a single `vendor`, so a feed that inserted could permanently
-- squat a CVE under the wrong vendor (demonstrated live by CVE-2022-0778).
--
-- ⛔ ALTER-only, deliberately: these columns are NOT in the CREATE TABLE body
-- above. `CREATE TABLE IF NOT EXISTS` is a no-op on every already-deployed
-- server, so a column added there alone would never reach production — the
-- incident CLAUDE.md records twice (device_versions.serial,
-- audit_findings.matched_rule_ids). Adding them here covers a fresh install
-- (schema.sql runs top to bottom) and an upgrade identically.
--
-- ⛔ NO SCORE IS NULL, NEVER 0. An EPSS of 0.00000 is a real measurement
-- ("essentially never exploited"); the absence of one is not a measurement at
-- all. Reading these three columns together tells the states apart:
--
--   epss_checked_at IS NULL                  -- the feed has never looked this
--                                            -- advisory up
--   epss_checked_at set, epss_score IS NULL  -- looked up; FIRST publishes no
--                                            -- score for this identifier. Live
--                                            -- on this fleet that is 59 of
--                                            -- 1,004 rows, and all 59 are
--                                            -- `PAN-SA-*` Palo Alto advisory
--                                            -- ids, which are not CVEs at all
--   epss_score = 0                           -- FIRST published a genuine zero
--
-- Never write 0 for an absent score, never coerce NULL to 0 in a query or a
-- renderer, and sort with NULLS LAST — the same rule as firewall_rules.hit_count.
--
-- ⛔ epss_score is a PROBABILITY (0-1, "chance of exploitation in the next 30
-- days") and epss_percentile is a RANK among all scored CVEs. They are
-- different quantities that both live in [0,1] and must never be conflated in a
-- column, a label or an axis: 0.02 probability sits near the 80th percentile.

-- Probability of exploitation in the next 30 days, 0-1. NULL = no score.
ALTER TABLE advisories ADD COLUMN IF NOT EXISTS epss_score NUMERIC(6, 5);
-- Rank of that probability among all scored CVEs, 0-1. NOT the probability.
ALTER TABLE advisories ADD COLUMN IF NOT EXISTS epss_percentile NUMERIC(6, 5);
-- FIRST's OWN date for this score. ⛔ Mandatory alongside a score: EPSS is
-- re-modelled and republished DAILY, so a score with no date cannot be told
-- from one frozen in place by a feed that silently stopped running. The feed
-- refuses to store a score it cannot date.
ALTER TABLE advisories ADD COLUMN IF NOT EXISTS epss_score_date DATE;
-- The EPSS model that produced the score (e.g. 'v2026.06.15'). Scores are not
-- comparable across model versions, which is the same provenance lesson
-- cvss_source/cvss_version exist for. NULL when the source did not say — the
-- per-CVE api.first.org fallback does not publish it, and labelling a new score
-- with the previous run's model would be worse than admitting we do not know.
ALTER TABLE advisories ADD COLUMN IF NOT EXISTS epss_model_version TEXT;
-- When SecVault last LOOKED THIS CVE UP, whether or not a score came back.
-- ⛔ Stamped only after a fetch actually succeeded. Stamping it after a failed
-- download would assert "we checked and there is no score", which is the
-- failed-read-as-a-fact bug. A recent epss_checked_at beside an old
-- epss_score_date is the honest reading of "we looked today; FIRST no longer
-- scores this identifier" — the feed never clears a score.
ALTER TABLE advisories ADD COLUMN IF NOT EXISTS epss_checked_at TIMESTAMPTZ;

-- "Which of our advisories are most likely to be exploited" is the whole point
-- of the feed, so the ordering it will be read in is indexed. NULLS LAST
-- matches how an unmeasured value must be sorted everywhere in this codebase.
CREATE INDEX IF NOT EXISTS idx_advisories_epss_score
  ON advisories (epss_score DESC NULLS LAST);

-- ── user_device_scopes (v2.168.0) ─────────────────────────────────────────
-- Per-user restriction of WHICH firewalls a local account may see.
--
-- Absence of any row for a user means UNSCOPED: that account sees the whole
-- fleet, which is how this product has always behaved and is what every
-- existing account keeps. A user with at least one row is SCOPED and sees
-- exactly those devices.
--
-- The asymmetry is deliberate and is the same call the LDAP mapping table
-- makes: zero rows is "nobody has expressed an intent", not "deny everything".
-- Making an empty table mean deny would lock every existing installation out
-- of its own platform on the deploy that delivers this.
--
-- /!\ THAT ASYMMETRY MAKES `device_id ... ON DELETE CASCADE` A LATENT ACCESS
-- WIDENING, AND THE FK IS NOT WHAT GUARDS IT. Deleting the LAST firewall in an
-- account's scope removes its last row, which by the rule above promotes that
-- account from "sees one firewall" to "sees every firewall" -- silently, as a
-- side effect of retiring an unrelated device.
--
-- ON DELETE RESTRICT is NOT the fix: it would make an ordinary device deletion
-- fail with a foreign-key error naming an internal table, for an administrator
-- who has done nothing wrong. The guard is at the DELETION POINTS instead --
-- scopesEmptiedByDeviceDeletion() in lib/deviceScope.js, called by both
-- app/api/devices/[id]/route.js and the delete Server Action in
-- app/(dashboard)/devices/page.js -- which refuse the delete and name the
-- accounts. If a THIRD path to deleting a device is ever added, it needs the
-- same call.
CREATE TABLE IF NOT EXISTS user_device_scopes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_by TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_user_device_scopes
  ON user_device_scopes (user_id, device_id);
CREATE INDEX IF NOT EXISTS idx_user_device_scopes_user
  ON user_device_scopes (user_id);

-- ── os_branch_cycles (v2.229.0) ───────────────────────────────────────────
-- WHICH BRANCH OF A VENDOR OS IS STILL SUPPORTED. Pulled from the hub's third
-- signed feed by lib/feeds/osHub.js and read by lib/osBranchData.js.
--
-- /!\ `vendor` IS THE FEED'S DISPLAY NAME ('Palo Alto'), NOT A SECVAULT SLUG
-- ('paloalto'), and that is deliberate: this is the publisher's corpus stored
-- as published. lib/osBranch.js's PRODUCT_FOR_VENDOR owns the one translation,
-- so a device vendor meets a feed vendor in exactly one place.
--
-- /!\ KEYED (vendor, product, cycle) -- ALL THREE. '7.4' is a FortiOS branch
-- and also a PAN-OS branch, with different support dates; keying on the cycle
-- alone would let one vendor's lifecycle answer for another's firewall. The
-- same mistake advisories.cve_id made by carrying one vendor, which CLAUDE.md
-- records as permanent once made.
--
-- /!\ EVERY DATE IS NULLABLE AND `extended_end_date` IS A SEPARATE DATE, NOT A
-- LONGER support_end_date. PAN-OS 10.1 is standard-supported to 2024-12-01 and
-- extended to 2026-03-31. Collapsing the pair into one column tells a customer
-- with no extended contract that their branch lives 16 months longer than it
-- does, and tells one who has the contract that it is already dead. Four
-- states, never three -- see branchState() in lib/osBranch.js.
--
-- /!\ `confidence` IS NOT NULL BECAUSE IT MUST BE SURFACED. PAN-OS dates are
-- 'high' (Palo Alto's own EOL summary table); FortiOS and Cisco IOS-XE are
-- 'low' (endoflife.date, an aggregator). A low-confidence date rendered as
-- though the vendor had confirmed it is this codebase's signature bug wearing a
-- lifecycle hat -- a confident, plausible, possibly wrong date on the strength
-- of which somebody schedules or defers an upgrade. `vendor_link` is the
-- official page an aggregator row cites, so a reader can check it.
--
-- /!\ `lts` IS TRI-STATE. It is NULL for every PAN-OS row in the live corpus
-- because Palo Alto's table does not state it; a NOT NULL DEFAULT false would
-- assert "this is not a long-term-support branch" from a field nobody
-- published -- the hit_count DEFAULT 0 bug in a column nobody would check.
--
-- /!\ NOT a latest-snapshot-per-device table and NOT partitioned: 54 rows
-- today, one per published branch, fully regenerated by the publisher on every
-- feed. Rows absent from a verified non-empty feed are DELETED by applyOsFeed
-- -- a retained row would go on telling an operator that a long-dead branch is
-- the vendor's current statement.
CREATE TABLE IF NOT EXISTS os_branch_cycles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vendor TEXT NOT NULL,
  product TEXT NOT NULL,
  cycle TEXT NOT NULL,
  release_date DATE,
  support_end_date DATE,
  extended_end_date DATE,
  latest_version TEXT,
  lts BOOLEAN,
  confidence TEXT NOT NULL,
  source TEXT NOT NULL,
  vendor_link TEXT,
  feed_version TEXT,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- The upsert's ON CONFLICT target. A plain index would not serve it.
CREATE UNIQUE INDEX IF NOT EXISTS uq_os_branch_cycles
  ON os_branch_cycles (vendor, product, cycle);
CREATE INDEX IF NOT EXISTS idx_os_branch_cycles_product
  ON os_branch_cycles (product, cycle);

-- ===========================================================================
-- INDICATOR WATCHLIST (Phase 8d, Phase 1) -- .ai-codex/indicator-watchlist-proposal.md
-- ===========================================================================
-- An indicator (IOC) list matched AT INGEST in services/collector.js, where
-- every event is already parsed and in memory, writing a PERMANENT hit row.
--
-- /!\ WHY AT INGEST RATHER THAN AT HUNT TIME, measured 2026-11-27: asking
-- "has anything on this fleet contacted these domains" over
-- syslog_events.url_hostname -- which has NO INDEX and NO ROLLUP -- cost
-- 4m15s to 10m+ PER DAY of history and was abandoned after 2 of 51 days.
-- /!\ The decisive property is PERMANENCE, not speed. url_hostname dies with
-- the partitions, so the question becomes permanently unanswerable; a hit row
-- is ~150 bytes and accumulates history from the day the list exists.
-- /!\ WRITE COST ON A CLEAN FLEET IS ZERO. Nothing is written unless an
-- indicator matches, unlike the rollups, which write continuously whatever
-- happens. This feature's cost scales with FINDINGS, not with traffic.
--
-- /!\ A CLEAN WATCHLIST IS NOT PROOF OF ABSENCE, and anything querying these
-- tables directly must say so. Measured 2026-11-27: only 7 of 17 firewalls
-- send hostname-bearing logs with usable volume, and Palo Alto writes a URL
-- row only for `block-url` and `alert` -- NO PLAIN-ALLOW ROW EXISTS. Zero rows
-- here means "not seen on the firewalls that report, for requests that were
-- blocked or alerted", never "it did not happen".
--
-- /!\ Phase 1 is EXACT MATCH ONLY ('domain', 'ip'), so observed_value always
-- equals value_normalised and there is no cardinality risk at all. The inexact
-- types (domain_suffix, hostname_prefix, cidr) are Phase 2 precisely because
-- one suffix indicator can match thousands of DGA subdomains in a day and
-- needs a cap whose overflow is DISCLOSED.
--
-- /!\ Both tables need an explicit per-table GRANT SELECT for claude_readonly
-- AND nocvault_readonly in lib/schema-grants.sql -- never a blanket grant.
-- Neither holds a secret, so neither needs the device_credentials exclusion.

-- The watchlist itself.
--
-- /!\ `value` and `value_normalised` are SPLIT for the reason
-- ldap_role_mappings splits group_dn from group_dn_normalised: the operator's
-- own spelling is what they recognise on screen, and the normalised form is
-- the only thing that may ever be compared. One column doing both jobs means
-- the same indicator can be stored twice and row order decides which matches.
--
-- /!\ `severity` IS NULLABLE AND NULL MEANS UNRATED. Never defaulted -- an IOC
-- list frequently publishes no severity, and inventing one is the
-- hit_count DEFAULT 0 bug in a column nobody would think to check.
--
-- /!\ `expires_at` is evaluated at LOAD TIME by indicatorStore.loadIndicatorRows,
-- not by a cron job, so a lapsed indicator stops matching the moment it lapses
-- -- the same call compliance_exceptions makes about its own mandatory expiry.
CREATE TABLE IF NOT EXISTS threat_indicators (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  indicator_type TEXT NOT NULL,
  value TEXT NOT NULL,
  value_normalised TEXT NOT NULL,
  label TEXT,
  source TEXT,
  reference TEXT,
  severity TEXT,
  is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  expires_at TIMESTAMPTZ,
  created_by TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT uq_threat_indicators UNIQUE (indicator_type, value_normalised)
);
CREATE INDEX IF NOT EXISTS idx_threat_indicators_enabled
  ON threat_indicators (indicator_type) WHERE is_enabled;

-- One row per (indicator, firewall, source address, matched field, observed
-- value, LOCAL day). PERMANENT -- it outlives the partitions that produced it,
-- which is the whole point.
--
-- /!\ ON DELETE RESTRICT on indicator_id is DELIBERATE: CASCADE would destroy
-- the evidence an indicator found the moment somebody tidies the list, which
-- is the configRetention rule ("retention deleted the only copy" is strictly
-- worse than a large database). It needs an app-level NAMED REFUSAL offering
-- is_enabled = false instead, because a bare RESTRICT surfaces as an FK error
-- naming an internal table -- the same shape as
-- scopesEmptiedByDeviceDeletion().
--
-- /!\ device_id is NULL for an unmatched sender. NEVER INVENT ONE -- an
-- unmanaged firewall whose traffic hits an indicator is a finding, not noise.
--
-- /!\ src_user NULL means the vendor reported none, NOT "no user". Measured
-- 2026-11-27: src_user was NULL on 0 of 22,765 Palo Alto URL rows, i.e. on
-- exactly the rows this feature matches most often.
--
-- /!\ hit_date IS DERIVED IN THE SERVER'S LOCAL ZONE via the SHARED isoDay()
-- from lib/engines/complianceTrend.js -- never toISOString(), and never a
-- third local-day implementation. The nightly jobs write CURRENT_DATE, which PostgreSQL also
-- evaluates locally; a UTC-derived key misfiles every hit for 7 hours out of
-- 24. That is the bug complianceTrend.js shipped and v2.228.2 fixed, and
-- CLAUDE.md requires a third reader of a DATE column to reuse one of the two
-- existing implementations rather than write another.
--
-- /!\ THE REASON ABOVE IS `CURRENT_DATE`, NOT THE PARTITIONS, AND AN EARLIER
-- DRAFT OF THIS COMMENT ARGUED IT FROM THE PARTITIONS AND WAS WRONG. Measured
-- on production 2026-11-30: the partition NAME is built from UTC date parts
-- while the emitted bound is a ZONE-LESS literal that PostgreSQL resolves in
-- the session TimeZone (Asia/Bangkok), so syslog_events_20261130 really covers
-- '2026-11-30 00:00:00+07' -> '2026-12-01 00:00:00+07'. A local hit_date
-- therefore AGREES with the bounds -- but do not rest this decision on that,
-- because the partition zone is an open question (roadmap row 72) and the
-- CURRENT_DATE reason cannot expire.
--
-- /!\ UNIQUE NULLS NOT DISTINCT, for the reason the rollups use it: device_id
-- and src_ip are honestly nullable, and with plain NULLS DISTINCT every flush
-- inserts another "unknown device" row instead of incrementing one. The usual
-- workaround -- an 'unknown' sentinel -- is the fabricated-value pattern this
-- schema bans everywhere else.
--
-- /!\ first_seen_at/last_seen_at are IDEMPOTENT under the upsert's
-- LEAST/GREATEST, so a spool replay cannot move them. hit_count is NOT
-- idempotent: a replay over-counts it by exactly as much as the replay
-- duplicates rows in syslog_events itself, which is already that table's
-- documented behaviour ("storing evidence twice beats losing it once"). Read
-- the timestamps as exact and the count as approximate in that one direction.
CREATE TABLE IF NOT EXISTS indicator_hits (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  indicator_id UUID NOT NULL REFERENCES threat_indicators(id) ON DELETE RESTRICT,
  device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
  matched_field TEXT NOT NULL,
  observed_value TEXT NOT NULL,
  src_ip INET,
  src_user TEXT,
  dst_ip INET,
  action TEXT,
  log_class TEXT,
  log_subtype TEXT,
  hit_date DATE NOT NULL,
  hit_count BIGINT NOT NULL,
  first_seen_at TIMESTAMPTZ NOT NULL,
  last_seen_at TIMESTAMPTZ NOT NULL,
  CONSTRAINT indicator_hits_grain UNIQUE NULLS NOT DISTINCT
    (indicator_id, device_id, src_ip, matched_field, observed_value, hit_date)
);
-- The two reads a surface will make: "what is new" and "everything for this
-- indicator".
--
-- /!\ "SIZED BY FINDINGS, NOT TRAFFIC" IS TRUE ONLY AT THE SHIPPED SCOPE, AND
-- THIS COMMENT USED TO ASSERT IT UNCONDITIONALLY. It holds for the exact and
-- inexact HOSTNAME/IP types (Phases 1-2): those are bounded by
-- (indicators x sources x days) and the whole hostname axis measures ~4 MB/day
-- on this fleet. It becomes FALSE for a `cidr` indicator on `dst_ip`, measured
-- at ~5.4M rows/day -- that is traffic-sized, and it is why `cidr` is deferred
-- behind a prefix floor and a row budget rather than simply added as a type.
-- Whoever lands `cidr` must re-derive both indexes here in the same commit.
--
-- /!\ AND THE TABLE IS NO LONGER PERMANENT-WITHOUT-BOUND. Retention lives in
-- lib/engines/indicatorHitRetention.js, runs inside the daily
-- [snapshot-retention] job on its own window (INDICATOR_HIT_RETENTION_DAYS),
-- and NEVER deletes the newest row for an (indicator_id, device_id) pair at any
-- age -- because an absence of rows reads as "this indicator never hit", so
-- ageing out the last one would silently turn a YES into a NO. Read that
-- engine's header before changing anything about this table's lifetime.
CREATE INDEX IF NOT EXISTS idx_indicator_hits_recent
  ON indicator_hits (last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_indicator_hits_indicator
  ON indicator_hits (indicator_id, hit_date DESC);
CREATE INDEX IF NOT EXISTS idx_indicator_hits_device
  ON indicator_hits (device_id, hit_date DESC) WHERE device_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Forcepoint SMC administrative domain (2026-12-30)
--
-- /!\ THE COMPANION ALTER IS NOT OPTIONAL. `CREATE TABLE IF NOT EXISTS` guards
-- table CREATION and says nothing about columns, so the declaration added to the
-- `devices` body above reaches FRESH INSTALLS ONLY. Every already-deployed
-- server keeps the old shape and the first query selecting this column crashes
-- with "column devices.smc_domain does not exist" -- the trap CLAUDE.md names
-- under "Database", where the CREATE TABLE body still looks correct in the diff.
--
-- No grant entry is needed: `devices` is granted at TABLE level in
-- lib/schema-grants.sql, which that file documents as the reason
-- devices.last_cve_assessed_at needed no entry of its own either. Checked, not
-- assumed.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS smc_domain TEXT;

-- ---------------------------------------------------------------------------
-- Rule-collection completeness (2026-12-30, v2.247.0)
--
-- /!\ COMPANION ALTERS, same reason as smc_domain above: `CREATE TABLE IF NOT
-- EXISTS` guards table creation only, so the declarations added to the `devices`
-- body reach FRESH INSTALLS ONLY. Every deployed server keeps the old shape and
-- the first query selecting these columns crashes.
--
-- No grant entry needed: `devices` is granted at TABLE level.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS last_rules_partial BOOLEAN;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS last_rules_partial_reason TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS last_rules_skipped_count INTEGER;
