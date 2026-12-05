// The genesis.bin at the root of this repository is the network's first block: the file a node
// is started with (`--genesis`), and byte for byte what `csd genesis` writes. Until December 2026
// the file here was an early fixture that no real build accepts.

use csd::chain::index::header_hash;
use csd::codec::consensus_bincode;
use csd::crypto::txid;
use csd::params::{GENESIS_HASH, INITIAL_BITS, INITIAL_REWARD};
use csd::types::Block;

#[test]
fn the_repositorys_genesis_file_is_the_networks_first_block() {
    let bytes: &[u8] = include_bytes!("../genesis.bin");
    let block: Block = consensus_bincode().deserialize(bytes).expect("genesis.bin decodes as a block");
    assert_eq!(header_hash(&block.header), GENESIS_HASH, "its header is the one every node carries the hash of");
    assert_eq!(consensus_bincode().serialize(&block).unwrap(), bytes, "and the file is that block and nothing more");

    // The header commits to the body: one transaction, the first reward, paid to the all-zero address.
    assert_eq!(block.txs.len(), 1);
    assert_eq!(block.header.merkle, txid(&block.txs[0]));
    assert_eq!((block.header.prev, block.header.bits), ([0u8; 32], INITIAL_BITS));
    assert_eq!(block.txs[0].outputs.len(), 1);
    assert_eq!((block.txs[0].outputs[0].value, block.txs[0].outputs[0].script_pubkey), (INITIAL_REWARD, [0u8; 20]));
}
