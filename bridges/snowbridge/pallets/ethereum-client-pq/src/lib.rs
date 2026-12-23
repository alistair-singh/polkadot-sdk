// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2023 Snowfork <hello@snowfork.com>
//! Ethereum client for PQ Orbit (EIP-8558). Prototype.
//!
//! Follows Ethereum finality by checking the leanXMSS signatures of the core attesters on duty in
//! one slot, instead of a sync committee's. The consensus rules are in the `pq-light-client` crate;
//! this pallet adds storage, relevance checks, fees and message proofs.
//!
//! * [`Call::force_checkpoint`]: root sets the chain parameters and a trusted core snapshot.
//! * [`Call::submit`]: a confirmed slot that proves a finalized header, the next epoch's core, or
//!   both. The core must be updated every epoch, in order. Free on success if it is useful.
//! * [`Call::set_operating_mode`]: root halts or resumes the client.
#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;

mod impls;
pub mod weights;

#[cfg(feature = "runtime-benchmarks")]
mod benchmarking;
#[cfg(test)]
mod tests;

use alloc::boxed::Box;
use frame_support::{dispatch::PostDispatchInfo, pallet_prelude::*, transactional};
use frame_system::pallet_prelude::*;
use snowbridge_beacon_primitives::CompactBeaconState;
use snowbridge_core::{BasicOperatingMode, RingBufferMap, RingBufferMapImpl};
use sp_core::H256;

pub use pallet::*;
pub use pq_light_client as pq;
pub use weights::WeightInfo;

pub const LOG_TARGET: &str = "ethereum-client-pq";

/// SHA-256 for `pq-light-client`, by host function.
#[no_mangle]
fn pq_light_client_sha256(data: &[u8]) -> [u8; 32] {
	sp_io::hashing::sha2_256(data)
}

/// Finalized headers kept for message proofs. Same number as the current client.
pub type MaxFinalizedHeadersToKeep = ConstU32<5120>;
type FinalizedStateBuffer<T> = RingBufferMapImpl<
	u32,
	MaxFinalizedHeadersToKeep,
	FinalizedBeaconStateIndex<T>,
	FinalizedBeaconStateMapping<T>,
	FinalizedBeaconState<T>,
	OptionQuery,
>;

#[frame_support::pallet]
pub mod pallet {
	use super::*;

	#[pallet::pallet]
	pub struct Pallet<T>(_);

	#[pallet::config]
	pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
		/// Minimum gap in slots between finalized headers for a header import to be free.
		#[pallet::constant]
		type FreeHeadersInterval: Get<u32>;
		type WeightInfo: WeightInfo;
	}

	#[pallet::event]
	#[pallet::generate_deposit(pub(super) fn deposit_event)]
	pub enum Event<T: Config> {
		BeaconHeaderImported {
			block_hash: H256,
			slot: u64,
		},
		/// The core table moved to `epoch`.
		CoreUpdated {
			epoch: u64,
		},
		OperatingModeChanged {
			mode: BasicOperatingMode,
		},
	}

	#[pallet::error]
	pub enum Error<T> {
		Halted,
		NotBootstrapped,
		InvalidChainConfig,
		/// Nothing new: no next core, and no header newer than the latest finalized one.
		IrrelevantUpdate,
		/// The new finalized header is so far ahead that blocks in between couldn't be proven.
		InvalidFinalizedHeaderGap,
		// Rejections by `pq-light-client`, see `pq_light_client::Error`.
		WrongEpoch,
		InvalidCoreMembers,
		InvalidCoreProof,
		InvalidFinalityProof,
		InvalidBlockRootsProof,
		WrongVote,
		InvalidParticipation,
		SignerNotOnDuty,
		SignerVotedTwice,
		BelowThreshold,
		InvalidSignature,
		EmptyUpdate,
		// Message proofs.
		HeaderNotFinalized,
		HeaderHashTreeRootFailed,
		ExpectedFinalizedHeaderNotStored,
		InvalidAncestryMerkleProof,
		InvalidExecutionHeader,
		InvalidExecutionHeaderProof,
	}

	/// Parameters of the Ethereum chain being followed.
	#[pallet::storage]
	pub type ChainConfig<T: Config> = StorageValue<_, pq::Config, OptionQuery>;

	/// Core members of one epoch with their keys and balances, and its committee seed.
	/// About 370 KB on mainnet.
	#[pallet::storage]
	#[pallet::unbounded]
	pub type CurrentCore<T: Config> = StorageValue<_, pq::Store, OptionQuery>;

	#[pallet::storage]
	pub type InitialCheckpointRoot<T: Config> = StorageValue<_, H256, ValueQuery>;

	#[pallet::storage]
	pub type LatestFinalizedBlockRoot<T: Config> = StorageValue<_, H256, ValueQuery>;

	/// Slot and block roots by finalized block root.
	#[pallet::storage]
	pub type FinalizedBeaconState<T: Config> =
		StorageMap<_, Identity, H256, CompactBeaconState, OptionQuery>;

	#[pallet::storage]
	pub type FinalizedBeaconStateIndex<T: Config> = StorageValue<_, u32, ValueQuery>;

	#[pallet::storage]
	pub type FinalizedBeaconStateMapping<T: Config> =
		StorageMap<_, Identity, u32, H256, ValueQuery>;

	#[pallet::storage]
	pub type OperatingMode<T: Config> = StorageValue<_, BasicOperatingMode, ValueQuery>;

	#[pallet::call]
	impl<T: Config> Pallet<T> {
		/// Sets or resets the client. The caller vouches for `snapshot.header`.
		#[pallet::call_index(0)]
		#[pallet::weight(T::WeightInfo::force_checkpoint())]
		#[transactional]
		pub fn force_checkpoint(
			origin: OriginFor<T>,
			config: pq::Config,
			snapshot: Box<pq::CoreSnapshot>,
		) -> DispatchResult {
			ensure_root(origin)?;
			Self::process_checkpoint(config, &snapshot)
		}

		#[pallet::call_index(1)]
		#[pallet::weight(Pallet::<T>::update_weight(update))]
		#[transactional]
		pub fn submit(origin: OriginFor<T>, update: Box<pq::Update>) -> DispatchResultWithPostInfo {
			ensure_signed(origin)?;
			ensure!(!OperatingMode::<T>::get().is_halted(), Error::<T>::Halted);
			Self::process_update(&update)
		}

		#[pallet::call_index(3)]
		#[pallet::weight((T::DbWeight::get().reads_writes(1, 1), DispatchClass::Operational))]
		pub fn set_operating_mode(
			origin: OriginFor<T>,
			mode: BasicOperatingMode,
		) -> DispatchResult {
			ensure_root(origin)?;
			OperatingMode::<T>::set(mode);
			Self::deposit_event(Event::OperatingModeChanged { mode });
			Ok(())
		}
	}

	impl<T: Config> Pallet<T> {
		pub fn update_weight(update: &pq::Update) -> Weight {
			let signatures =
				update.confirmation.votes.iter().map(|v| v.signatures.len()).sum::<usize>() as u32;
			match update.next_core {
				Some(_) => T::WeightInfo::submit_with_next_core(signatures),
				None => T::WeightInfo::submit(signatures),
			}
		}

		pub(crate) fn process_checkpoint(
			config: pq::Config,
			snapshot: &pq::CoreSnapshot,
		) -> DispatchResult {
			ensure!(config.is_valid(), Error::<T>::InvalidChainConfig);
			let core = pq::Store::new(&config, snapshot).map_err(Error::<T>::from)?;
			let root = Self::store_finalized_header(&snapshot.header, snapshot.block_roots_root);
			InitialCheckpointRoot::<T>::set(root);
			Self::deposit_event(Event::CoreUpdated { epoch: core.epoch });
			CurrentCore::<T>::put(core);
			ChainConfig::<T>::put(config);
			Ok(())
		}

		pub(crate) fn process_update(update: &pq::Update) -> DispatchResultWithPostInfo {
			let config = ChainConfig::<T>::get().ok_or(Error::<T>::NotBootstrapped)?;
			let latest_slot = FinalizedBeaconState::<T>::get(LatestFinalizedBlockRoot::<T>::get())
				.ok_or(Error::<T>::NotBootstrapped)?
				.slot;

			// Turn away useless updates before reading the core table and checking signatures. A
			// next core for the wrong epoch is rejected with the votes, also before
			// their signatures.
			let new_finality =
				update.finality.as_ref().filter(|f| f.finalized_header.slot > latest_slot);
			ensure!(
				new_finality.is_some() || update.next_core.is_some(),
				Error::<T>::IrrelevantUpdate
			);
			// `block_roots` covers this many slots; a larger gap would leave blocks unprovable.
			ensure!(
				new_finality.map_or(true, |f| {
					f.finalized_header.slot <=
						latest_slot.saturating_add(config.slots_per_historical_root)
				}),
				Error::<T>::InvalidFinalizedHeaderGap
			);

			let mut core = CurrentCore::<T>::get().ok_or(Error::<T>::NotBootstrapped)?;
			core.apply(&config, update).map_err(Error::<T>::from)?;

			if update.next_core.is_some() {
				Self::deposit_event(Event::CoreUpdated { epoch: core.epoch });
				CurrentCore::<T>::put(core);
			}
			if let Some(f) = new_finality {
				Self::store_finalized_header(&f.finalized_header, f.block_roots_root);
			}

			// Each epoch's core can only be imported once, so every one of those is free.
			let free_from = latest_slot.saturating_add(T::FreeHeadersInterval::get().into());
			let free = update.next_core.is_some() ||
				new_finality.is_some_and(|f| f.finalized_header.slot >= free_from);
			Ok(PostDispatchInfo {
				actual_weight: None,
				pays_fee: if free { Pays::No } else { Pays::Yes },
			})
		}

		/// Returns the header's root.
		pub(crate) fn store_finalized_header(header: &pq::Header, block_roots_root: pq::H) -> H256 {
			let (root, slot) = (H256(header.root().0), header.slot);
			FinalizedStateBuffer::<T>::insert(
				root,
				CompactBeaconState { slot, block_roots_root: H256(block_roots_root.0) },
			);
			LatestFinalizedBlockRoot::<T>::set(root);
			tracing::info!(target: LOG_TARGET, %root, %slot, "💫 Updated latest finalized block.");
			Self::deposit_event(Event::BeaconHeaderImported { block_hash: root, slot });
			root
		}
	}

	impl<T> From<pq::Error> for Error<T> {
		fn from(e: pq::Error) -> Self {
			match e {
				pq::Error::WrongEpoch => Self::WrongEpoch,
				pq::Error::BadMembers => Self::InvalidCoreMembers,
				pq::Error::BadSetProof => Self::InvalidCoreProof,
				pq::Error::BadFinalityProof => Self::InvalidFinalityProof,
				pq::Error::BadBlockRootsProof => Self::InvalidBlockRootsProof,
				pq::Error::WrongVote => Self::WrongVote,
				pq::Error::BadParticipation => Self::InvalidParticipation,
				pq::Error::NotOnDuty => Self::SignerNotOnDuty,
				pq::Error::VotedTwice => Self::SignerVotedTwice,
				pq::Error::BelowThreshold => Self::BelowThreshold,
				pq::Error::BadSignature => Self::InvalidSignature,
				pq::Error::Empty => Self::EmptyUpdate,
			}
		}
	}
}
