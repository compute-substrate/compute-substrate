// tests/pq_crypto.rs
//
// The cryptographic pieces of the post-quantum rule change, on their own: SLH-DSA-SHA2-128s under
// the context "csd/tx/v1", the new address, a key record's commitment, and the signature tree.
//
// tests/fixtures/pq_slh_noble.txt was made by @noble/post-quantum 0.7.1, the library Doorway and
// the kit carry. The same file was run through RustCrypto's slh-dsa 0.2.0 outside this repository:
// all three give the same keys from the seed and the same deterministic signature, byte for byte.

use std::collections::HashMap;

use csd::crypto::{
    hash160, hash160_new, key_commitment, sha256, sha256d, sig_tree_leaf, sig_tree_root,
    sig_tree_root_of, sign_slh_digest, slh_keypair_from_seed, txid, verify_sig_jobs,
    verify_slh_digest, wtxid, SigJob,
};
use csd::params::{SLH_PUB_BYTES, SLH_SIG_BYTES};
use csd::types::{AppPayload, OutPoint, Transaction, TxIn, TxOut};

fn fixture() -> HashMap<String, Vec<u8>> {
    let text = include_str!("fixtures/pq_slh_noble.txt");
    let mut m = HashMap::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=').expect("key=hex");
        m.insert(k.to_string(), hex::decode(v).expect("hex"));
    }
    m
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().expect("length")
}

#[test]
fn keys_and_signatures_match_the_js_library() {
    let m = fixture();
    let seed: [u8; 48] = arr(&m["seed"]);
    let digest: [u8; 32] = arr(&m["digest"]);
    let pk: [u8; SLH_PUB_BYTES] = arr(&m["pub"]);

    // The same 48 bytes give the same key pair.
    let (sk, pk_here) = slh_keypair_from_seed(&seed);
    assert_eq!(&sk[..], &m["sk"][..], "secret key from the seed");
    assert_eq!(pk_here, pk, "public key from the seed");

    // The deterministic signature is the same bytes, so the whole signing path agrees.
    let det = sign_slh_digest(&digest, &sk, false).unwrap();
    assert_eq!(&det[..], &m["sig_det"][..], "deterministic signature");

    // Both of the JS library's signatures under the context are accepted.
    let sig_det: [u8; SLH_SIG_BYTES] = arr(&m["sig_det"]);
    let sig_hedged: [u8; SLH_SIG_BYTES] = arr(&m["sig_hedged"]);
    verify_slh_digest(&digest, &sig_det, &pk).unwrap();
    verify_slh_digest(&digest, &sig_hedged, &pk).unwrap();

    // A hedged signature made here is a different signature, and is accepted.
    let hedged = sign_slh_digest(&digest, &sk, true).unwrap();
    assert_ne!(&hedged[..], &det[..]);
    verify_slh_digest(&digest, &hedged, &pk).unwrap();
}

#[test]
fn what_must_be_refused_is_refused() {
    let m = fixture();
    let digest: [u8; 32] = arr(&m["digest"]);
    let pk: [u8; SLH_PUB_BYTES] = arr(&m["pub"]);
    let sig: [u8; SLH_SIG_BYTES] = arr(&m["sig_det"]);

    // Made under the empty context: a signature for anything else never passes as a transaction's.
    let noctx: [u8; SLH_SIG_BYTES] = arr(&m["sig_noctx"]);
    assert!(verify_slh_digest(&digest, &noctx, &pk).is_err(), "empty context");

    // One bit flipped, at the start, in the middle and at the end of the signature.
    for pos in [0usize, 15, 16, 500, 3000, SLH_SIG_BYTES - 1] {
        let mut bad = sig;
        bad[pos] ^= 1;
        assert!(verify_slh_digest(&digest, &bad, &pk).is_err(), "flipped bit at {pos}");
    }

    // Another digest, and another key (either half of it).
    let mut other = digest;
    other[31] ^= 1;
    assert!(verify_slh_digest(&other, &sig, &pk).is_err(), "another digest");
    for pos in [0usize, 31] {
        let mut bad = pk;
        bad[pos] ^= 1;
        assert!(verify_slh_digest(&digest, &sig, &bad).is_err(), "another key");
    }
}

#[test]
fn the_new_address_and_the_commitment() {
    let m = fixture();
    let pk: [u8; SLH_PUB_BYTES] = arr(&m["pub"]);

    // commitment = sha256( sha256(tag) || sha256(tag) || 0x01 || pub32 ), tag "CSD/key/v1"
    let tag = sha256(b"CSD/key/v1");
    let mut pre = Vec::new();
    pre.extend_from_slice(&tag);
    pre.extend_from_slice(&tag);
    pre.push(1);
    pre.extend_from_slice(&pk);
    assert_eq!(key_commitment(&pk), sha256(&pre));
    assert_eq!(&key_commitment(&pk)[..], &m["commitment"][..], "the JS side computes the same");

    // address = hash160( 0x01 || pub32 ), and never the hash of the bare key
    let mut tagged = vec![1u8];
    tagged.extend_from_slice(&pk);
    assert_eq!(hash160_new(&pk), hash160(&tagged));
    assert_ne!(hash160_new(&pk), hash160(&pk));
}

// The reference values of the Certificate Transparency Merkle tree (RFC 6962 and RFC 9162 share
// the construction): eight entries, and the root after each.
#[test]
fn the_signature_tree_is_rfc_9162s() {
    let entries = [
        "", "00", "10", "2021", "3031", "40414243", "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    ];
    let roots = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];
    let leaves: Vec<[u8; 32]> =
        entries.iter().map(|e| sig_tree_leaf(&hex::decode(e).unwrap())).collect();
    for n in 1..=entries.len() {
        assert_eq!(hex::encode(sig_tree_root_of(&leaves[..n])), roots[n - 1], "{n} entries");
    }
    // The empty tree is SHA-256 of nothing.
    assert_eq!(
        hex::encode(sig_tree_root_of(&[])),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

fn tx_with_sig(sig: Vec<u8>, value: u64) -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TxIn { prevout: OutPoint { txid: [7u8; 32], vout: 0 }, script_sig: sig }],
        outputs: vec![TxOut { value, script_pubkey: [9u8; 20] }],
        locktime: 0,
        app: AppPayload::None,
    }
}

#[test]
fn the_root_fixes_signatures_and_the_id_does_not() {
    let coinbase = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout: OutPoint { txid: [0u8; 32], vout: u32::MAX },
            script_sig: 5u64.to_le_bytes().to_vec(),
        }],
        outputs: vec![TxOut { value: 50, script_pubkey: [1u8; 20] }],
        locktime: 5,
        app: AppPayload::None,
    };
    let a = tx_with_sig(vec![0xAA; 99], 10);
    let mut a2 = a.clone();
    a2.inputs[0].script_sig[98] ^= 1;
    let b = tx_with_sig(vec![0xBB; 99], 11);

    // Same transaction, another signature: the id is the same, the whole-transaction hash is not.
    assert_eq!(txid(&a), txid(&a2));
    assert_ne!(wtxid(&a), wtxid(&a2));
    let bytes = csd::codec::consensus_bincode().serialize(&a).unwrap();
    assert_eq!(wtxid(&a), sha256d(&bytes));

    // A block with only its coinbase has the root of the empty tree; the coinbase is never a leaf.
    assert_eq!(sig_tree_root(&[coinbase.clone()]), sha256(&[]));
    assert_eq!(sig_tree_root(&[coinbase.clone(), a.clone()]), sig_tree_leaf(&wtxid(&a)));

    let root = sig_tree_root(&[coinbase.clone(), a.clone(), b.clone()]);
    assert_ne!(root, sig_tree_root(&[coinbase.clone(), a2, b.clone()]), "a changed signature");
    assert_ne!(root, sig_tree_root(&[coinbase, b, a]), "another order");
}

// NIST's own published values for checking an SLH-DSA-SHA2-128s signature (the external, pure
// interface, which is the one the rules use): two that must be accepted and twelve that must be
// refused, among them a changed message, a change in each part of the signature, and a signature
// one byte too long or too short. These carry their own messages and contexts, so they are run
// through the signature library the node uses, directly.
#[test]
fn nists_published_values() {
    use fips205::slh_dsa_sha2_128s as slh;
    use fips205::traits::{SerDes, Verifier};

    let text = include_str!("fixtures/nist_slh_sha2_128s_sigver.txt");
    let (mut accepted, mut refused) = (0, 0);
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split(' ').collect();
        assert_eq!(f.len(), 7, "seven fields a line");
        let h = |s: &str| if s == "-" { Vec::new() } else { hex::decode(s).expect("hex") };
        let (expect, pk, msg, ctx, sig) = (f[1] == "1", h(f[2]), h(f[3]), h(f[4]), h(f[5]));

        // A key or a signature of the wrong length is refused before any checking, as a
        // signature area of the wrong length is.
        let got = match (<[u8; SLH_PUB_BYTES]>::try_from(&pk[..]), <[u8; SLH_SIG_BYTES]>::try_from(&sig[..])) {
            (Ok(pk), Ok(sig)) => slh::PublicKey::try_from_bytes(pk)
                .map(|k| k.verify(&msg, &sig, &ctx))
                .unwrap_or(false),
            _ => false,
        };
        assert_eq!(got, expect, "NIST test {} ({})", f[0], f[6]);
        if got {
            accepted += 1;
        } else {
            refused += 1;
        }
    }
    assert_eq!((accepted, refused), (2, 12));
}

// A block's signatures are checked together, on one thread or on several. The verdict is the same
// either way: all pass, or the error of the first that fails, by its place in the list.
#[test]
fn many_threads_give_the_verdict_of_one() {
    let m = fixture();
    let digest: [u8; 32] = arr(&m["digest"]);
    let pk: [u8; SLH_PUB_BYTES] = arr(&m["pub"]);
    let good = || SigJob::New { digest, sig: Box::new(arr(&m["sig_det"])), pub32: pk };
    let bad_new = || {
        let mut sig: [u8; SLH_SIG_BYTES] = arr(&m["sig_hedged"]);
        sig[4000] ^= 1;
        SigJob::New { digest, sig: Box::new(sig), pub32: pk }
    };
    let bad_old = || SigJob::Old { digest, sig64: [7u8; 64], pub33: [2u8; 33] };

    let all_good: Vec<SigJob> = (0..9).map(|_| good()).collect();
    for workers in [1, 2, 4, 16] {
        verify_sig_jobs(&all_good, workers).expect("nine good signatures");
        verify_sig_jobs(&[], workers).expect("no signatures at all");
    }

    // Two that fail, of different kinds: the one that stands first is the one reported.
    let mixed = |first_old: bool| -> Vec<SigJob> {
        let (x, y) = if first_old { (bad_old(), bad_new()) } else { (bad_new(), bad_old()) };
        vec![good(), good(), x, good(), good(), good(), y, good(), good()]
    };
    for first_old in [true, false] {
        let want = verify_sig_jobs(&mixed(first_old), 1).expect_err("a bad signature").to_string();
        for workers in [2, 3, 4, 9, 16] {
            let got = verify_sig_jobs(&mixed(first_old), workers).expect_err("a bad signature").to_string();
            assert_eq!(got, want, "{workers} threads");
        }
    }
    assert_ne!(
        verify_sig_jobs(&mixed(true), 4).unwrap_err().to_string(),
        verify_sig_jobs(&mixed(false), 4).unwrap_err().to_string(),
        "the two kinds fail with different words, so the order is really what is tested"
    );
}
