// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2023 Snowfork <hello@snowfork.com>
//! Message proofs against finalized headers. Same steps as `snowbridge-pallet-ethereum-client`, for
//! Gloas-style execution commitments only: PQ keeps the payload bid at the same place in the block.
use super::*;
use alloc::vec::Vec;
use pq::{merkle::branch_root, B};
use snowbridge_beacon_primitives::{CommitmentScheme, ExecutionProof};
use snowbridge_verification_primitives::{
	receipt::verify_receipt_proof,
	Log, Proof,
	VerificationError::{self, *},
	Verifier,
};
use sp_runtime::DispatchError;

/// `signed_execution_payload_bid.message.parent_block_hash` in `BeaconBlockBody`.
const EXECUTION_BLOCK_HASH_GINDEX: u64 = 2856;

fn proves(leaf: H256, branch: &[H256], gindex: u64, root: H256) -> bool {
	let branch: Vec<_> = branch.iter().map(|n| B(n.0)).collect();
	branch_root(B(leaf.0), &branch, gindex) == Some(B(root.0))
}

impl<T: Config> Verifier for Pallet<T> {
	fn verify(event_log: &Log, proof: &Proof) -> Result<(), VerificationError> {
		ensure!(!OperatingMode::<T>::get().is_halted(), VerificationError::Halted);
		let receipts_root = Self::verify_execution_proof(&proof.execution_proof)
			.map_err(|e| InvalidExecutionProof(e.into()))?;
		let receipt = verify_receipt_proof(receipts_root, event_log.tx_index, &proof.receipt_proof)
			.ok_or(InvalidProof)?;
		let found = receipt.logs().iter().any(|l| {
			l.data.data.0 == event_log.data &&
				l.address.0 == event_log.address.0 &&
				l.topics().iter().map(|t| t.0).eq(event_log.topics.iter().map(|t| t.0))
		});
		ensure!(found, LogNotFound);
		Ok(())
	}
}

impl<T: Config> Pallet<T> {
	/// Proves an execution header in a finalized beacon block or an ancestor of one. Returns its
	/// receipts root.
	pub(crate) fn verify_execution_proof(proof: &ExecutionProof) -> Result<H256, DispatchError> {
		let config = ChainConfig::<T>::get().ok_or(Error::<T>::NotBootstrapped)?;
		let root = proof
			.header
			.hash_tree_root()
			.map_err(|_| Error::<T>::HeaderHashTreeRootFailed)?;
		let finalized = |root| {
			FinalizedBeaconState::<T>::get(root).ok_or(Error::<T>::ExpectedFinalizedHeaderNotStored)
		};
		match &proof.ancestry_proof {
			Some(ancestry) => {
				let state = finalized(ancestry.finalized_block_root)?;
				ensure!(proof.header.slot < state.slot, Error::<T>::HeaderNotFinalized);
				let n = config.slots_per_historical_root;
				ensure!(
					proves(
						root,
						&ancestry.header_branch,
						n + proof.header.slot % n,
						state.block_roots_root
					),
					Error::<T>::InvalidAncestryMerkleProof
				);
			},
			None => {
				finalized(root)?;
			},
		}
		let commitment = proof
			.execution_header
			.commitment(CommitmentScheme::BlockHash)
			.map_err(|_| Error::<T>::InvalidExecutionHeader)?;
		ensure!(
			proves(
				commitment.leaf(),
				&proof.execution_branch,
				EXECUTION_BLOCK_HASH_GINDEX,
				proof.header.body_root
			),
			Error::<T>::InvalidExecutionHeaderProof
		);
		Ok(commitment.receipts_root())
	}
}
