// tests/pq_key_record_vectors.rs
//
// The key record, value for value, against the Cairn developer's file
// `key-record-draft-vectors-2026-12-04.md` (fourth version): the fixed bytes, two keys with their
// commitments, new addresses and record bytes, a whole binding transaction, a signature in the new
// form, and what must be refused. His values were made in JavaScript and Python; here the node's
// own functions give them. The three spends of his section 5 are in tests/pq_rules.rs, which has
// the toy chain they need.

use csd::crypto::{
    hash160, hash160_new, key_commitment, sha256, sighash, sign_slh_digest,
    sign_tx_compact_secp256k1, slh_keypair_from_seed, txid, verify_sig, verify_slh_digest,
};
use csd::params::{KEY_RECORD_DOMAIN, KEY_RECORD_URI, SCRIPTSIG_NEW_BYTES, SLH_TX_CONTEXT};
use csd::state::keys::key_record_commitment;
use csd::state::utxo::parse_scriptsig;
use csd::types::{AppPayload, OutPoint, Transaction, TxIn, TxOut};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}
fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().expect("length")
}
fn enc<T: serde::Serialize>(v: &T) -> Vec<u8> {
    csd::codec::consensus_bincode().serialize(v).expect("encode")
}

const PUB_A: &str = "202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c";
const COMMIT_A: &str = "1dff318c4115043acd991f5f299e0883fcecc829c526ba24ce55ae8682dffeda";
const DIGEST: &str = "1d92e53ba8c1a75dec09be8d1a8c29126fc812d78a99d5588a90e495d4cc2573";
const WHOLE_TX: &str = "010000000100000000000000111111111111111111111111111111111111111111111111111111111111111100000000630000000000000040278d0bb62a4361edb7ca8b02e5de07dfc7c43489bba6cab8a8a2c1cbf244ecf51ed17a9a895f803b564c1cd3b0e54d91a59e19a72b62fa2cbd9680ffbdeb3dcc210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817980100000000000000c068780400000000751e76e8199196d454941c45d1b3a323f1433bd6000000000100000007000000000000006373642e6b65791dff318c4115043acd991f5f299e0883fcecc829c526ba24ce55ae8682dffeda1100000000000000736c682d6473612d736861322d313238738096980000000000";

fn seed_a() -> [u8; 48] {
    std::array::from_fn(|i| i as u8)
}

#[test]
fn section_1_the_fixed_values() {
    assert_eq!(hex::encode(sha256(b"CSD/key/v1")), "aa9b68ede3904def8ded2aab5744423096faffe6e9880cd66c4b36c324cb626d");
    assert_eq!(KEY_RECORD_DOMAIN.as_bytes(), &h("6373642e6b6579")[..]);
    assert_eq!(KEY_RECORD_URI.as_bytes(), &h("736c682d6473612d736861322d31323873")[..]);
    assert_eq!(KEY_RECORD_URI.len(), 17);
    assert_eq!(10_000_000u64.to_le_bytes().to_vec(), h("8096980000000000"));
    assert_eq!(SLH_TX_CONTEXT, &h("6373642f74782f7631")[..]);
}

#[test]
fn section_2_two_keys() {
    let cases = [
        (
            seed_a(),
            PUB_A,
            COMMIT_A,
            "03fc4f4d486941c2f49ad355e968e44df4f3083e",
            "0100000007000000000000006373642e6b65791dff318c4115043acd991f5f299e0883fcecc829c526ba24ce55ae8682dffeda1100000000000000736c682d6473612d736861322d313238738096980000000000",
        ),
        (
            [0xffu8; 48],
            "ffffffffffffffffffffffffffffffff508b3b1cfe5ac21509c0801f4d4534ff",
            "8cc84561f9078bb42a629f83b012650ae650a4d71783228c0be3dd24abf99a16",
            "f697d1e335061babe39170795bec04016c98a75d",
            "0100000007000000000000006373642e6b65798cc84561f9078bb42a629f83b012650ae650a4d71783228c0be3dd24abf99a161100000000000000736c682d6473612d736861322d313238738096980000000000",
        ),
    ];
    for (seed, public, commitment, address, record) in cases {
        let (_sk, pk) = slh_keypair_from_seed(&seed);
        assert_eq!(hex::encode(pk), public, "public key");
        assert_eq!(hex::encode(key_commitment(&pk)), commitment, "commitment");
        assert_eq!(hex::encode(hash160_new(&pk)), address, "new address");
        let app = AppPayload::Propose {
            domain: KEY_RECORD_DOMAIN.to_string(),
            payload_hash: key_commitment(&pk),
            uri: KEY_RECORD_URI.to_string(),
            expires_epoch: 10_000_000,
        };
        let bytes = enc(&app);
        assert_eq!(bytes.len(), 84);
        assert_eq!(hex::encode(bytes), record, "the record's bytes");
    }
}

#[test]
fn section_3_a_whole_binding_transaction() {
    let whole = h(WHOLE_TX);
    assert_eq!(whole.len(), 279);
    let tx: Transaction = csd::codec::consensus_bincode().deserialize(&whole).expect("the node decodes it");
    assert_eq!(enc(&tx), whole, "and encodes it back to the same bytes");

    // Built here from its parts, it is the same transaction.
    let author = arr::<20>(&h("751e76e8199196d454941c45d1b3a323f1433bd6"));
    let mut built = Transaction {
        version: 1,
        inputs: vec![TxIn { prevout: OutPoint { txid: [0x11; 32], vout: 0 }, script_sig: vec![] }],
        outputs: vec![TxOut { value: 75_000_000, script_pubkey: author }],
        locktime: 0,
        app: AppPayload::Propose {
            domain: "csd.key".to_string(),
            payload_hash: arr(&h(COMMIT_A)),
            uri: "slh-dsa-sha2-128s".to_string(),
            expires_epoch: 10_000_000,
        },
    };
    let stripped = enc(&built);
    assert_eq!(stripped.len(), 180);
    assert_eq!(
        hex::encode(&stripped),
        "01000000010000000000000011111111111111111111111111111111111111111111111111111111111111110000000000000000000000000100000000000000c068780400000000751e76e8199196d454941c45d1b3a323f1433bd6000000000100000007000000000000006373642e6b65791dff318c4115043acd991f5f299e0883fcecc829c526ba24ce55ae8682dffeda1100000000000000736c682d6473612d736861322d313238738096980000000000"
    );

    assert_eq!(hex::encode(txid(&tx)), "ecc7849813477114d2510cbd90163947bb6c1c5990571874fd0e2e8064bf430c");
    assert_eq!(hex::encode(sighash(&tx)), DIGEST);

    // The old-form signature area: the test key's public key, its address, and a signature that
    // verifies. The node's own signer gives the same 99 bytes (both use the nonce of RFC 6979).
    let area = &tx.inputs[0].script_sig;
    assert_eq!(area.len(), 99);
    let (sig64, pub33) = parse_scriptsig(area).expect("the old form");
    assert_eq!(hex::encode(pub33), "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    assert_eq!(hash160(&pub33), author);
    verify_sig(&tx, &sig64, &pub33).expect("the signature verifies");
    let mut sk = [0u8; 32];
    sk[31] = 1;
    let (sig_here, pub_here) = sign_tx_compact_secp256k1(&built, sk);
    assert_eq!((sig_here, pub_here), (sig64, pub33), "the node's signer gives the same signature");
    let mut ss = vec![64u8];
    ss.extend_from_slice(&sig_here);
    ss.push(33);
    ss.extend_from_slice(&pub_here);
    built.inputs[0].script_sig = ss;
    assert_eq!(enc(&built), whole);

    // It is a key record, exactly, and commits to the key of vector A.
    assert_eq!(key_record_commitment(&tx).map(hex::encode).as_deref(), Some(COMMIT_A));
    assert_eq!(tx.outputs[0].script_pubkey, author);
}

#[test]
fn section_4_a_signature_in_the_new_form() {
    let (sk, pk) = slh_keypair_from_seed(&seed_a());
    let digest: [u8; 32] = arr(&h(DIGEST));
    let sig = sign_slh_digest(&digest, &sk, false).expect("sign");
    assert_eq!(hex::encode(&sig[..16]), "5d74b77cc6db21fe9c3f7bdef223309a");
    assert_eq!(hex::encode(sha256(&sig)), "2c11e82a7325f7bf074ed2f44a43d17e74591676a1c4e29f4e70eb948f33ef6a");
    let mut area = vec![1u8];
    area.extend_from_slice(&pk);
    area.extend_from_slice(&sig);
    assert_eq!(area.len(), SCRIPTSIG_NEW_BYTES);
    assert_eq!(hex::encode(sha256(&area)), "7dee04c9aefa8a5e7e0452ee5c67ab43ab36a86016240061edcc98519ecb1114");
    verify_slh_digest(&digest, &sig, &pk).expect("verifies under csd/tx/v1");
}

#[test]
fn section_5_what_must_be_refused() {
    use fips205::slh_dsa_sha2_128s as slh;
    use fips205::traits::{SerDes, Verifier};

    // The signature of section 4 under any other context, and with one bit changed.
    let (sk, pk) = slh_keypair_from_seed(&seed_a());
    let digest: [u8; 32] = arr(&h(DIGEST));
    let sig = sign_slh_digest(&digest, &sk, false).unwrap();
    let key = slh::PublicKey::try_from_bytes(pk).unwrap();
    assert!(key.verify(&digest, &sig, b"csd/tx/v1"));
    assert!(!key.verify(&digest, &sig, b""));
    assert!(!key.verify(&digest, &sig, b"csd/tx/v2"));
    assert!(!key.verify(&digest, &sig, b"csd/login/v1"));
    let mut bad = sig;
    bad[100] ^= 1;
    assert!(!key.verify(&digest, &bad, b"csd/tx/v1"));
    assert!(verify_slh_digest(&digest, &bad, &pk).is_err());

    // A record whose text is not exactly the 17 bytes is not a key record.
    let texts = [
        ("upper case", "534c482d4453412d534841322d31323873"),
        ("a trailing space", "736c682d6473612d736861322d3132387320"),
        ("a trailing line feed", "736c682d6473612d736861322d313238730a"),
        ("a trailing zero byte", "736c682d6473612d736861322d3132387300"),
        ("one character short", "736c682d6473612d736861322d313238"),
        ("another parameter set", "736c682d6473612d736861322d31323866"),
    ];
    for (what, text) in texts {
        let tx = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![],
            locktime: 0,
            app: AppPayload::Propose {
                domain: "csd.key".to_string(),
                payload_hash: arr(&h(COMMIT_A)),
                uri: String::from_utf8(h(text)).unwrap(),
                expires_epoch: 10_000_000,
            },
        };
        assert_eq!(key_record_commitment(&tx), None, "{what}");
    }
}
