//! End-to-end paid-transfer flow against a running f1r3node shard.
//!
//! Each test is `#[ignore]`-gated so `cargo test` without the shard
//! still passes cleanly:
//!
//! 1. `mint_returns_a_listing_uri` — Alice deploys the factory via
//!    `tokenized_transfer_mint`; the deploy result decodes as a `GUri`
//!    both from exploratory `post_block_data` and from the signed
//!    deploy's mint-reply observation channel.
//! 2. `mint_reply_has_the_tagged_shape` — defensive guard against
//!    the Rholang factory drifting away from the `[true, uri]`
//!    reply contract.
//! 3. `complete_tokenized_transfer_flow_decrypts_the_sold_file` — the
//!    end-to-end capstone. SELF-wrap → sign+deploy mint+purchase →
//!    read factory reply off the reply channel → decrypt back to
//!    plaintext.
//! 4. `owner_rmdir_reply_is_ok` — Alice mints, Alice rmdirs. The
//!    factory's owner-check sees args == ownerDeployerId and
//!    replies `[true]`.
//! 5. `non_owner_rmdir_reply_is_fserr_perm` — Alice mints, Bob
//!    rmdirs. The factory's owner-check sees args != ownerDeployerId
//!    and replies `[false, FSERR_PERM, "only the listing owner can
//!    rmdir"]`. The caller's deployer-id is forwarded as the
//!    factory's `args` parameter because `rho:system:deployerId`
//!    inside a stored contract body resolves to the publisher's
//!    identity, not the invoker's.
//!
//! All of these need a shard reachable at
//! `F1R3DRIVE_NODE_HOST:F1R3DRIVE_NODE_PORT` (defaults to
//! `127.0.0.1:40401`). Bring one up from `f1r3node-rust`:
//!
//! ```sh
//! cd ../f1r3node-rust/docker && docker compose -f standalone.yml up -d
//! # ... wait for /api/ready on :40403 ...
//! cargo test -p f1r3drive --test e2e_tokenized_transfer -- --ignored
//! ```

mod common;

use f1r3drive_client::{DeployToSign, KeyPair, NodeClient};
use f1r3drive_crypto::{envelope, generate_key};
use f1r3drive_rho::{
    decode_mint_reply, decode_reply, decode_rmdir_reply, tokenized_transfer_mint,
    tokenized_transfer_rmdir, transfer_snippet, FsReply, MintReplyPayload, TokenizedTransferError,
    TOKENIZED_TRANSFER_MINT_REPLY_PREFIX, TOKENIZED_TRANSFER_RMDIR_REPLY_PREFIX,
};
use f1r3drive_wallet::RevAddress;

/// Alice's dev signing key — standalone bootstrap/validator key from
/// `f1r3node-rust/docker/.env`. Her vault is pre-funded in genesis
/// (`standalone-wallets.txt`) so mint deploys can pay phlo.
const ALICE_PRIVATE_KEY_HEX: &str =
    "5f668a7ee96d944a4494cc947e4005e172d7ab3461ee5538f1f2a45a835e9657";

/// Alice's REV address, derived from the same key by the standalone
/// genesis script. Pinned so the test is deterministic — if genesis
/// derivation drifts, update both constants in lock-step with
/// `standalone-wallets.txt`.
const ALICE_REV_ADDRESS: &str = "1111AtahZeefej4tvVR6ti9TJtv8yxLebT31SCEVDCKMNikBk5r3g";

/// Bob's dev signing key — reuse a non-genesis validator key so
/// `rmdir` sees a *different* deployer id than the mint. Note Bob's
/// vault isn't funded, so purchase-flow tests have to pre-fund via
/// a REV transfer from Alice; this slice only exercises mint + rmdir
/// which don't need Bob to pay.
const BOB_PRIVATE_KEY_HEX: &str =
    "357cdc4201a5650830e0bc5a03299a30038d9934ba4c7ab73ec164ad82471ff9";

/// Must match the shard's `--shard-id`; default dev shards use
/// `"root"`.
const SHARD_ID: &str = "root";

/// Submit a signed deploy under `signer`, propose a block, return the
/// reply decoded from the deploy's return channel via a follow-up
/// `exploratory_deploy` against the same term shape. Admission +
/// propose cover the signed-write path; the exploratory call lets us
/// pull the mint URI (which the mutating path doesn't surface
/// through `post_block_data`).
///
/// The caveat: the mint deploy allocates fresh unforgeable names, so
/// a second exploratory of the same term produces a *different* URI.
/// We instead rely on the fact that `insertArbitrary` registers
/// durable state; the exploratory lookup against the first URI should
/// still resolve the factory. The two tests below cover both halves.
async fn submit_signed(
    client: &mut NodeClient,
    signer: &KeyPair,
    term: &str,
) -> Result<Option<String>, String> {
    let mut to_sign = DeployToSign::new_now(term.to_string(), SHARD_ID.to_string());
    match client.status().await {
        Ok(s) => to_sign.valid_after_block_number = s.last_finalized_block_number.max(0),
        Err(e) if e.is_unimplemented() => {}
        Err(e) => return Err(format!("status: {e}")),
    }
    let signed = to_sign.sign(signer).map_err(|e| format!("sign: {e}"))?;
    client
        .do_deploy(signed)
        .await
        .map_err(|e| format!("deploy: {e}"))?;
    // Standalone shards auto-propose; a follow-up explicit propose
    // can race and surface "No new deploys to propose." That's
    // success-equivalent for admission, so we filter it out. On
    // success the ProposeAck message carries the block hash we need
    // for get_data_at_name queries.
    match client.propose(false).await {
        Ok(ack) => Ok(extract_block_hash(&ack.message)),
        Err(e) => {
            let msg = format!("{e}");
            if msg.contains("No new deploys") {
                Ok(None)
            } else {
                Err(format!("propose: {e}"))
            }
        }
    }
}

/// Pull the block hash out of a propose ack. The server returns a
/// human-readable string like `"Success! Block <hash> created and
/// added."`; we grab the longest hex run as the hash.
fn extract_block_hash(msg: &str) -> Option<String> {
    msg.split_whitespace()
        .filter(|w| w.len() >= 32 && w.chars().all(|c| c.is_ascii_hexdigit()))
        .max_by_key(|w| w.len())
        .map(str::to_string)
}

/// Unique per-call nonce for observation channels. Nanoseconds since
/// the epoch is good enough — serial_test guarantees no overlap, and
/// `#[test]` runs within a single process won't collide below µs
/// resolution.
fn fresh_nonce() -> String {
    format!(
        "{:016x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

/// Sign + submit a mint, then pull the resulting listing URI off
/// `@"tokenized_transfer:mint-reply:<nonce>"` via `get_data_at_name`.
/// Returns the URI as it came back from the shard. Panics on any
/// RPC error or missing reply — the tests want a hard failure, not
/// a silent skip.
async fn mint_and_get_payload(
    client: &mut NodeClient,
    signer: &KeyPair,
    owner_rev: &str,
) -> MintReplyPayload {
    let nonce = fresh_nonce();
    let mint = tokenized_transfer_mint(
        owner_rev,
        1,
        "alice-prefix",
        "listing-channel",
        &[0u8; 32],
        &nonce,
    );
    let block_hash = submit_signed(client, signer, mint.term())
        .await
        .expect("signed mint deploy")
        .expect("propose must return a block hash");
    let channel = format!("{TOKENIZED_TRANSFER_MINT_REPLY_PREFIX}{nonce}");
    let pars = client
        .get_data_at_name(
            NodeClient::string_channel_name(&channel),
            &block_hash,
            false,
        )
        .await
        .expect("get_data_at_name on mint-reply channel");
    assert!(
        !pars.is_empty(),
        "mint-reply channel {channel} should carry the URI + escrow address"
    );
    let reply = decode_reply(&pars[pars.len() - 1..]).expect("decode mint reply");
    decode_mint_reply(reply).expect("mint reply must carry (uri, escrow_address)")
}

/// Sign + submit an rmdir deploy, then pull the factory's reply off
/// `@"tokenized_transfer:rmdir-reply:<nonce>"`.
async fn rmdir_and_get_reply(
    client: &mut NodeClient,
    signer: &KeyPair,
    listing_uri: &str,
) -> Result<(), TokenizedTransferError> {
    let nonce = fresh_nonce();
    let rmdir = tokenized_transfer_rmdir(listing_uri, &nonce);
    let block_hash = submit_signed(client, signer, rmdir.term())
        .await
        .expect("signed rmdir deploy")
        .expect("propose must return a block hash");
    let channel = format!("{TOKENIZED_TRANSFER_RMDIR_REPLY_PREFIX}{nonce}");
    let pars = client
        .get_data_at_name(
            NodeClient::string_channel_name(&channel),
            &block_hash,
            false,
        )
        .await
        .expect("get_data_at_name on rmdir-reply channel");
    assert!(
        !pars.is_empty(),
        "rmdir-reply channel {channel} should carry the factory reply"
    );
    let reply = decode_reply(&pars[pars.len() - 1..]).expect("decode rmdir reply shape");
    decode_rmdir_reply(reply)
}

#[tokio::test]
#[serial_test::serial]
#[ignore = "needs a running f1r3node on the configured endpoint"]
async fn mint_returns_a_listing_uri() {
    skip_if_no_node_async!();

    let host = common::node_host();
    let port = common::node_port();
    let mut client = NodeClient::connect(&host, port)
        .await
        .expect("connect to node");

    let alice = KeyPair::from_private_hex(ALICE_PRIVATE_KEY_HEX).expect("parse alice key");

    // (blob_prefix, blob_channel) + K_listing is what the factory
    // stores now. The actual ciphertext lives in the Fs-agent
    // bundle, uploaded chunk-wise by the daemon before mint; this
    // smoke test just wants the mint deploy to admit + emit a URI,
    // so hard-coded test values are fine (the factory never reads
    // them except to copy them into the state tuple).
    let blob_prefix = "alice-prefix-stand-in";
    let blob_channel = "listing-channel-stand-in";
    let k_listing = [0x11u8; 32];

    let nonce = fresh_nonce();
    let mint = tokenized_transfer_mint(
        ALICE_REV_ADDRESS,
        1_000,
        blob_prefix,
        blob_channel,
        &k_listing,
        &nonce,
    );

    // Exploratory first — proves the Rholang parses + the vault
    // lookup succeeds + `insertArbitrary` returns a URI.
    let exploratory = client
        .exploratory_deploy(mint.term(), "", false)
        .await
        .expect("exploratory mint");
    let reply = decode_reply(&exploratory.pars).expect("decode reply shape");
    let exploratory_payload =
        decode_mint_reply(reply).expect("mint reply must carry (uri, escrow_address)");
    assert!(
        !exploratory_payload.listing_uri.is_empty(),
        "listing URI should be non-empty"
    );
    assert!(
        !exploratory_payload.escrow_address.is_empty(),
        "escrow address should be non-empty"
    );

    // Signed deploy of the same source — proves the mint-reply
    // observation channel is actually written on-chain. The URI +
    // escrow from the signed deploy differ from the exploratory
    // ones (fresh unforgeables per deploy); both should be valid.
    let signed = mint_and_get_payload(&mut client, &alice, ALICE_REV_ADDRESS).await;
    assert!(
        signed.listing_uri.starts_with("rho:id:"),
        "URI shape should be rho:id:..."
    );
    assert!(
        signed.escrow_address.starts_with("1111"),
        "escrow address should be a base58 REV address (shards use 1111… prefix)"
    );
}

#[tokio::test]
#[serial_test::serial]
#[ignore = "needs a running f1r3node on the configured endpoint"]
async fn complete_tokenized_transfer_flow_decrypts_the_sold_file() {
    // ADR-0002 capstone: Alice SELF-wraps a file, mints a factory
    // on-chain, then (as her own buyer, collapsing identity to
    // stay within one funded genesis vault) runs the full
    // buyer-side purchase: deployerAuthKey → transfer into the
    // factory-owned escrow → factory.release. The released blob
    // must decrypt back to the original plaintext.
    //
    // Collapse-identity note: Alice-the-owner and Bob-the-buyer
    // share one signing key, so the vault transfer debits + credits
    // the same genesis-funded vault and balances don't drift. The
    // full code path still executes — specifically the parts that
    // forced the escrow redesign: `deployerAuthKey` resolution in
    // the buyer's own scope, the transfer-to-escrow dependency,
    // and the factory's balance-threshold check on release.
    skip_if_no_node_async!();

    let host = common::node_host();
    let port = common::node_port();
    let mut client = NodeClient::connect(&host, port)
        .await
        .expect("connect to node");

    // Plaintext Alice wants to sell. Wrap it as a SELF envelope
    // under a fresh K so the test exercises the real crypto path.
    let plaintext = b"this file is behind a paywall";
    let plaintext_filename = "manuscript.txt";
    let k_listing = generate_key();
    let (envelope, _fp) = envelope::wrap_self(&k_listing, plaintext_filename, plaintext)
        .expect("wrap_self under K_listing");

    let alice = KeyPair::from_private_hex(ALICE_PRIVATE_KEY_HEX).expect("parse alice key");

    // Step 1a: Chunk-upload the ciphertext to the Fs-agent bundle
    // via `ChainBlobStore::put`, keyed by a fresh listing UUID.
    // The factory never sees the ciphertext — only the (prefix,
    // channel) locator that points at this blob. This is the same
    // shape the daemon uses in `mint_listing_from_drop`.
    use f1r3drive_fs::blob_store::BlobStore;
    use f1r3drive_fs::chain_blob_store::ChainBlobStore;
    let runtime_handle = tokio::runtime::Handle::current();
    let blob_client = NodeClient::connect(&host, port)
        .await
        .expect("second client for blob uploads");
    let blob_store = ChainBlobStore::new(
        runtime_handle.clone(),
        blob_client,
        alice.clone(),
        "root".to_string(),
        false,
        "root".to_string(),
        None,
    );
    let alice_prefix = hex::encode(alice.public_key_bytes());
    let listing_channel = f1r3drive_fs::contract_template::mint_listing_id();
    tokio::task::spawn_blocking({
        let blob_store = blob_store;
        let alice_prefix = alice_prefix.clone();
        let listing_channel = listing_channel.clone();
        let ciphertext = envelope.bytes.clone();
        move || {
            blob_store
                .put(&alice_prefix, &listing_channel, &ciphertext)
                .expect("chunk upload of ciphertext before mint");
        }
    })
    .await
    .expect("spawn_blocking join");

    // Step 1b: Alice signs + submits the real `tokenized_transfer_mint`
    // with the locator. Reply yields `(listing_uri, escrow_address)`
    // — both anchored on-chain, both needed for the purchase that
    // follows.
    let mint_nonce = fresh_nonce();
    let price: u64 = 1_000;
    let mint = tokenized_transfer_mint(
        ALICE_REV_ADDRESS,
        price,
        &alice_prefix,
        &listing_channel,
        k_listing.as_bytes(),
        &mint_nonce,
    );
    let mint_block = submit_signed(&mut client, &alice, mint.term())
        .await
        .expect("signed mint deploy")
        .expect("propose must return a block hash");
    let mint_channel = format!("{TOKENIZED_TRANSFER_MINT_REPLY_PREFIX}{mint_nonce}");
    let mint_pars = client
        .get_data_at_name(
            NodeClient::string_channel_name(&mint_channel),
            &mint_block,
            false,
        )
        .await
        .expect("get_data_at_name on mint-reply channel");
    assert!(!mint_pars.is_empty(), "mint reply must land on the channel");
    let mint_reply =
        decode_reply(&mint_pars[mint_pars.len() - 1..]).expect("decode mint reply shape");
    let MintReplyPayload {
        listing_uri,
        escrow_address,
    } = decode_mint_reply(mint_reply).expect("mint reply shape (uri, escrow_address)");

    // Step 2: Alice (= buyer, collapse identity) signs + submits
    // the real `tokenized_transfer_purchase` snippet, which inside the
    // same deploy:
    //   (a) resolves her authKey (works — in-scope),
    //   (b) transfers `price` REV from her vault to the escrow,
    //   (c) calls `factory.release(buyer_rev)` which checks the
    //       escrow balance has advanced and releases blob + K.
    let purchase_nonce = fresh_nonce();
    // The real client-side `tokenized_transfer_purchase` snippet emits
    // only on `*return`. For a signed deploy we need a persistent
    // channel to pull the reply from — mirror the FactoryClient's
    // wrapper here.
    use f1r3drive_rho::tokenized_transfer_purchase;
    let inner =
        tokenized_transfer_purchase(&listing_uri, ALICE_REV_ADDRESS, &escrow_address, price);
    let purchase_channel = format!("{}{}", "tokenized_transfer:reply:", purchase_nonce);
    // Hoist the snippet shape, redirecting `return!` to also fan
    // out on the string observation channel.
    let purchase_term = inner.term().replace(
        "return!(reply)\n                ",
        &format!(
            "return!(reply) |\n                  @\"{}\"!(reply)\n                ",
            purchase_channel
        ),
    );
    let purchase_term = purchase_term.replace(
        "return!([false, \"FSERR_TRANSFER_FAILED\", msg])",
        &format!(
            "return!([false, \"FSERR_TRANSFER_FAILED\", msg]) | @\"{}\"!([false, \"FSERR_TRANSFER_FAILED\", msg])",
            purchase_channel
        ),
    );
    let purchase_term = purchase_term.replace(
        "return!([false, \"FSERR_VAULT_LOOKUP\", \"no buyer vault\"])",
        &format!(
            "return!([false, \"FSERR_VAULT_LOOKUP\", \"no buyer vault\"]) | @\"{}\"!([false, \"FSERR_VAULT_LOOKUP\", \"no buyer vault\"])",
            purchase_channel
        ),
    );
    let purchase_block = submit_signed(&mut client, &alice, &purchase_term)
        .await
        .expect("signed purchase deploy")
        .expect("propose must return a block hash");

    let purchase_pars = client
        .get_data_at_name(
            NodeClient::string_channel_name(&purchase_channel),
            &purchase_block,
            false,
        )
        .await
        .expect("get_data_at_name on purchase reply channel");
    assert!(
        !purchase_pars.is_empty(),
        "purchase reply must land on {purchase_channel}"
    );
    let reply = decode_reply(&purchase_pars[purchase_pars.len() - 1..])
        .expect("decode purchase reply shape");
    let payload = f1r3drive_rho::decode_purchase_reply(reply).expect(
        "purchase must succeed — check the shard logs for FSERR_TRANSFER_FAILED / \
         FSERR_VAULT_LOOKUP / FSERR_NOT_PAID",
    );

    // What came back must be the locator we minted with + the K.
    // The factory never sees the ciphertext; it just stores the
    // (prefix, channel) reference.
    assert_eq!(payload.blob_prefix, alice_prefix);
    assert_eq!(payload.blob_channel, listing_channel);
    assert_eq!(
        payload.k_listing,
        k_listing.as_bytes(),
        "released K must match the one Alice minted",
    );

    // Follow the locator: fetch the ciphertext from the Fs-agent
    // bundle, then decrypt with the released K and verify the
    // plaintext round-trips.
    let fetch_client = NodeClient::connect(&host, port)
        .await
        .expect("third client for blob fetch");
    let fetch_store = ChainBlobStore::new(
        runtime_handle,
        fetch_client,
        alice.clone(),
        "root".to_string(),
        false,
        "root".to_string(),
        None,
    );
    let encrypted_blob = tokio::task::spawn_blocking({
        let prefix = payload.blob_prefix.clone();
        let channel = payload.blob_channel.clone();
        move || fetch_store.get(&prefix, &channel)
    })
    .await
    .expect("spawn_blocking join")
    .expect("blob fetch")
    .expect("factory released a locator but the ciphertext isn't in the bundle");
    assert_eq!(encrypted_blob, envelope.bytes);
    let decrypted_k = f1r3drive_crypto::SymKey::from_bytes(&payload.k_listing)
        .expect("K_listing must be 32 bytes");
    let unwrapped = envelope::unwrap_self(&decrypted_k, &encrypted_blob)
        .expect("unwrap_self with the released K");
    assert_eq!(unwrapped.plaintext, plaintext);
    assert_eq!(unwrapped.filename, plaintext_filename);
}

#[tokio::test]
#[serial_test::serial]
#[ignore = "needs a running f1r3node on the configured endpoint"]
async fn owner_rmdir_reply_is_ok() {
    // Alice mints a durable factory under her signing identity,
    // then signs an rmdir against it. The factory's owner-check
    // sees caller == ownerDeployerId and replies [true]. We pull
    // that reply off the rmdir-reply observation channel.
    skip_if_no_node_async!();

    let host = common::node_host();
    let port = common::node_port();
    let mut client = NodeClient::connect(&host, port)
        .await
        .expect("connect to node");

    let alice = KeyPair::from_private_hex(ALICE_PRIVATE_KEY_HEX).expect("parse alice key");
    let uri = mint_and_get_payload(&mut client, &alice, ALICE_REV_ADDRESS)
        .await
        .listing_uri;

    let outcome = rmdir_and_get_reply(&mut client, &alice, &uri).await;
    assert!(
        outcome.is_ok(),
        "owner's rmdir should succeed with [true]; got {outcome:?}",
    );
}

#[tokio::test]
#[serial_test::serial]
#[ignore = "needs a running f1r3node on the configured endpoint"]
async fn non_owner_rmdir_reply_is_fserr_perm() {
    // Alice mints a durable factory. Bob — a different signing
    // identity — tries to rmdir it. The factory's owner-check sees
    // args != ownerDeployerId and replies `[false, "FSERR_PERM",
    // ...]`. The caller's deployer-id has to be passed as the
    // `args` parameter because `rho:system:deployerId` evaluated
    // inside a stored contract body resolves to the
    // contract-publisher's identity, not the current invoker's —
    // the tokenized_transfer_rmdir client snippet handles that
    // forwarding in the caller's own deploy context.
    skip_if_no_node_async!();

    let host = common::node_host();
    let port = common::node_port();
    let mut client = NodeClient::connect(&host, port)
        .await
        .expect("connect to node");

    let alice = KeyPair::from_private_hex(ALICE_PRIVATE_KEY_HEX).expect("parse alice key");
    let bob = KeyPair::from_private_hex(BOB_PRIVATE_KEY_HEX).expect("parse bob key");
    let bob_rev = RevAddress::from_public_key_bytes(bob.public_key_bytes())
        .expect("derive Bob's REV address")
        .to_base58();

    // Fund Bob's vault with enough REV to cover phlo. The client's
    // DEFAULT_PHLO_LIMIT is 10M at price 1, so give Bob a cushion.
    let fund = transfer_snippet(ALICE_REV_ADDRESS, &bob_rev, 1_000_000_000);
    submit_signed(&mut client, &alice, fund.term())
        .await
        .expect("alice funds bob");

    let uri = mint_and_get_payload(&mut client, &alice, ALICE_REV_ADDRESS)
        .await
        .listing_uri;

    match rmdir_and_get_reply(&mut client, &bob, &uri).await {
        Ok(()) => panic!("non-owner rmdir must be denied, not succeed"),
        Err(TokenizedTransferError::Agent(e)) => assert_eq!(
            e.code, "FSERR_PERM",
            "expected FSERR_PERM, got {}: {}",
            e.code, e.message,
        ),
        Err(other) => panic!("unexpected decode shape: {other:?}"),
    }
}

#[tokio::test]
#[serial_test::serial]
#[ignore = "needs a running f1r3node on the configured endpoint"]
async fn mint_reply_has_the_tagged_shape() {
    // Guards against a Rholang-side change breaking the reply
    // contract. Any `FsReply::Ok { payload }` with a non-empty byte
    // array as the first element is accepted; the deeper shape
    // (uri bytes = whatever `insertArbitrary` returned) is already
    // asserted in `mint_returns_a_listing_uri`.
    skip_if_no_node_async!();

    let host = common::node_host();
    let port = common::node_port();
    let mut client = NodeClient::connect(&host, port)
        .await
        .expect("connect to node");

    let mint = tokenized_transfer_mint(
        ALICE_REV_ADDRESS,
        1,
        "prefix",
        "channel",
        &[0u8; 32],
        &fresh_nonce(),
    );
    let exploratory = client
        .exploratory_deploy(mint.term(), "", false)
        .await
        .expect("exploratory mint");
    let reply = decode_reply(&exploratory.pars).expect("decode");
    match reply {
        FsReply::Ok { payload } => {
            assert!(!payload.is_empty(), "mint ok reply must carry a URI");
        }
        FsReply::Err(e) => panic!(
            "mint should succeed on a fresh factory: {}: {}",
            e.code, e.message
        ),
    }
}

/// Async flavour of the standard skip macro — see e2e_balance.rs.
#[macro_export]
macro_rules! skip_if_no_node_async {
    () => {
        if !$crate::common::node_available() {
            eprintln!(
                "skipping e2e test: no node reachable on {}:{} \
                 (bring up `docker/standalone.yml` first)",
                $crate::common::node_host(),
                $crate::common::node_port(),
            );
            return;
        }
    };
}
