# Design: Automatic user discovery (no `--track-pubkey`)

- **Status**: Proposed
- **Date**: 2026-12-08
- **Related**: [ADR-0002](../architecture/ADR-0002-extension-design.md) §Top-level tree (foreign-folder visibility invariant)

## Context

ADR-0002 states that every mount shows "`<other-pubkey-130hex>/` — other user's folder; empty readdir for us". The design intent is that every peer who has published anything to the shard surfaces as a folder at the root of every mount, and privacy is enforced by returning `Vec::new()` on readdir of a foreign folder.

The implementation drifted. `ExtensionFs::readdir_root` currently builds its listing from:

1. the daemon's own pubkey (`own_pubkey()`),
2. each `self.tracked` entry — populated from the CLI flag `--track-pubkey <hex>` (`crates/f1r3drive/src/main.rs:155`),
3. UUID folders for paid-transfer listings the daemon knows about (locally minted + fetched from each tracked peer's `_manifest` blob).

So two users mount the shard, each other's folders don't appear unless the operator explicitly passed `--track-pubkey`. The invariant in the ADR is not actually in effect.

This design restores it: every user the chain knows about should appear at root automatically; `--track-pubkey` becomes an optimisation (prime the set) rather than a prerequisite.

## Goal

Readdir at `/` on any extension-mode mount returns, without operator configuration:

- the daemon's own pubkey folder,
- every other pubkey that has at least one blob or manifest stored under the `root` bundle (whether that user is currently online or not),
- every live listing UUID known via the aggregated peer manifests.

`--track-pubkey` continues to work as a manual seed for peers that have not yet published anything (so Bob can see Alice's folder before Alice has created content).

## Non-goals

- Querying a global "all users ever on the network" list across shards. Scope is a single bundle on a single shard.
- Revocation / blocklist. A peer who published once stays visible forever (the on-chain state is append-only; an unpublish would require a per-user "tombstone" mechanism, deferred).
- Live presence (who's online right now). Only "has content" is observable.

## Design driver

**Prefer the implicit path over a new contract.** The chain already has a natural source of truth: the on-chain bundle dir enumerable by the newly-added `Dir.sortedEntries()` (f1r3node-rust PR #1295). Every per-user blob is stored under the `root` bundle with name `<pubkey-130hex>_<channel-hex>`; every user's root-level manifest lands at `<pubkey-130hex>_manifest`. Enumerating the bundle gives every pubkey the chain knows, for free.

Adding a dedicated registry contract would duplicate that information, introduce a registration step (and its deploy-phlo cost), and require a new consensus gadget for a problem the filesystem layer already answers.

## Recommended approach — implicit via bundle enumeration

### Data layout (already in place)

Nothing on-chain changes. The `root` bundle holds channels named:

- `<pubkey>_<cipher-name-hex>` — one per encrypted blob.
- `<pubkey>_manifest` — one per user who has published a listing manifest (via `publish_own_manifest` in `extension_fs.rs:412`).

The pubkey prefix is `PUBKEY_HEX_LEN` chars (uncompressed 65-byte secp256k1, hex-encoded), followed by a literal `_`, followed by the channel-hex. `crates/f1r3drive-fs/src/blob_store.rs::compose_channel` composes these; `strip_prefix` inverts.

### Client flow

A new method on `ChainBlobStore` (and the `BlobStore` trait):

```rust
/// Enumerate every distinct pubkey prefix with at least one entry
/// in the root bundle. Returns sorted-deterministic (natural
/// consequence of `Dir.sortedEntries` backing).
fn known_prefixes(&self) -> BlobResult<Vec<String>>;
```

Implementation: call `Dir.sortedEntries` on the bundle dir (same snippet that `list` already uses — this is `dir_entries` routed through PR #1295's `sortedEntries` method), parse each `<prefix>_<channel>` entry, collect distinct `prefix` values into a sorted `Vec<String>`.

`ExtensionFs` consumes it from `readdir_root`:

- Replace the "my pubkey + `self.tracked`" set with "my pubkey + `blobs.known_prefixes()` + `self.tracked`" (the last set is a superset that includes seed entries not yet backed by on-chain state).
- Cache the result behind a short TTL (default 2s) — a readdir burst (Finder issues 16+ per large dir) should not fan out to the chain 16 times.
- On every write that lands a new `<prefix>_<channel>` channel (i.e. every `blobs.put`), invalidate the cache so a just-written peer's folder appears on the next readdir.

### CLI changes

`--track-pubkey <hex>` stays as a priming override — still useful when:

- The operator wants Bob's folder to appear before Bob has published anything (Alice knows Bob's pubkey out-of-band, wants to RECV-wrap a file for him today).
- The shard is sparse and `known_prefixes()` would otherwise be empty / only self.

Add `--no-auto-discover` for operators who want the old behaviour (explicit-only). Defaults to disabled (auto-discover on).

### Finder / FUSE caching

Finder's readdir consumer caches the entry list for `--entry-timeout` (default 1s). On a fresh mount with 100 pubkeys, the first readdir is a single on-chain `sortedEntries` call that materialises up to the handler's `MAX_ENTRIES = 65_536` cap. 65k pubkey prefixes × 130 hex chars ≈ 8 MB of channel-name strings on the wire, within one exploratory deploy's phlo budget on `exploratory-deploy-phlo-limit = 500_000_000` (confirmed empirically on the demo shard).

Beyond ~65k users the handler cap becomes relevant — see Open questions.

## Alternative: dedicated registry contract (not recommended)

A new Rholang contract at a known URN, exposing:

- `register(pubkey, sig) -> ok` — user self-registers; signature over `register|pubkey|nonce` is verified against the pubkey, preventing third-party registration.
- `list() -> [pubkey, ...]` — read-only enumeration via `exploratory_deploy`.
- `unregister(pubkey, sig) -> ok` — out of scope (append-only state in v1).

Rejected because:

- Duplicates state the bundle already exposes.
- Requires every new user to sign + deploy a one-shot registration before they appear. First-write lag that isn't present in the implicit path.
- Adds a contract to the paid-transfer factory URN surface that the client has to look up.
- No functional advantage: the implicit path already has sort-determinism, append-only semantics, and per-user signing (every blob they stored is signed by their key via the deploy).

If a registry ever becomes necessary (e.g. to carry per-user metadata that isn't a blob — avatar, display name, capabilities), that's the right time to add one.

## Files to change

- `crates/f1r3drive-fs/src/blob_store.rs` — extend the `BlobStore` trait with `known_prefixes(&self) -> BlobResult<Vec<String>>`; add default impl backed by `list("")` with prefix extraction for stores that only implement `list`. `InMemoryBlobStore` and `ChainBlobStore` inherit; `SidecarBlobStore` forwards to its inner store.
- `crates/f1r3drive-fs/src/chain_blob_store.rs` — override `known_prefixes` to avoid the full `<prefix>_<channel>` list materialisation: it already calls `sortedEntries`, so just dedupe-by-prefix during decode. Returns sorted-deterministic.
- `crates/f1r3drive-fs/src/extension_fs.rs::readdir_root` — merge `blobs.known_prefixes()?` into the current `self.tracked`-based union; cache behind a `std::sync::Mutex<Option<(Instant, Vec<String>)>>` with a 2-second TTL. Invalidate on `put` paths that land a new prefix.
- `crates/f1r3drive/src/main.rs` — add `--no-auto-discover` flag (default false). No change to `--track-pubkey` semantics.
- `docs/architecture/ADR-0002-extension-design.md` — update the "foreign folder visibility" row in the table to describe the auto-discover source; keep the privacy guarantee statement unchanged.

## Verification

Smoke test using the existing `demo-shard/launch.sh` harness with a modified recipe that **omits** `--track-pubkey` from both daemons:

1. Launch shard, Alice, Bob. Neither passes `--track-pubkey`.
2. `ls /tmp/alice/` and `ls /tmp/bob/` — each shows only the owner's own pubkey folder at first (no on-chain content yet from the other).
3. Alice drops a file into her own folder: `echo private > /tmp/alice/$ALICE/private.txt`. Alice's daemon publishes a `<alice>_<cipher>` blob.
4. `ls /tmp/bob/` — Alice's pubkey folder now appears (after the 2s cache window; or immediately if Bob hasn't readdir'd root recently).
5. `ls /tmp/bob/$ALICE/` — returns empty (privacy invariant preserved).
6. Alice mints a paid-transfer listing. Both drives show the UUID folder at root as before.
7. Purchase flow still works end-to-end.
8. Unit test: `known_prefixes` on an `InMemoryBlobStore` with blobs under three distinct prefixes returns a sorted vec of exactly those three prefixes.

## Open questions

- **Scaling beyond 65k users.** `Dir.sortedEntries` hits `MAX_ENTRIES` at 65_536 — once the bundle crosses that, the enumeration silently truncates. Deferred: paginate via a cursor extension on `sortedEntries`, or switch to a per-user-count on-chain summary at an earlier layer. Not a problem for the demo shard.
- **Cache invalidation across daemons.** A write from Alice's daemon publishes the first `<alice>_...` blob. Bob's daemon's 2s TTL will only pick it up on the next readdir-at-root that occurs more than 2s after Alice's deploy finalises. For a demo this is fine; for a real-time UX we might want a push notification channel.
- **Should `--track-pubkey` imply "surface in root even if no on-chain content yet"?** Current design says yes — tracked peers are a strict superset of auto-discovered ones. Alternative: tracked = "also fetch manifest on next readdir" but still only surface if content exists. The superset semantics are friendlier for operators priming a known-good peer list.
