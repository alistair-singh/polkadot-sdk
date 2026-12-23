// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2023 Snowfork <hello@snowfork.com>
//! Weighs a mainnet-sized update: 7,168 core members, real signatures, no `core_root`. The files
//! come from `pq-proofs mainnet` and are too big to commit. `relayers-pq/README.md` in Snowfork/snowbridge says how to make them;
//! set `PQ_MAINNET_DIR` to their folder (absolute path) when building.
use super::{Pallet, *};
use codec::DecodeAll;
use frame_benchmarking::v2::*;
use frame_system::RawOrigin;

macro_rules! fixture {
	($n:literal) => {
		DecodeAll::decode_all(
			&mut &include_bytes!(concat!(
				env!("PQ_MAINNET_DIR"),
				"/",
				$n,
				".scale"
			))[..],
		)
		.expect("valid fixture")
	};
}
/// Bootstraps the client and returns an update with only the first `s` signatures.
fn setup<T: Config>(s: u32) -> pq::Update {
	let mut config: pq::Config = fixture!("config");
	config.threshold = (1, 1_000_000);
	Pallet::<T>::process_checkpoint(config, &fixture!("snapshot")).expect("snapshot");
	let mut update: pq::Update = fixture!("update-00497913");
	let votes = &mut update.confirmation.votes[0];
	let drop: alloc::vec::Vec<_> = votes.positions().skip(s as usize).collect();
	drop.iter().for_each(|p| votes.participation[p / 8] &= !(1 << (p % 8)));
	votes.signatures.truncate(s as usize);
	update
}

#[benchmarks]
mod benchmarks {
	use super::*;

	#[benchmark]
	fn force_checkpoint() {
		let (config, snapshot) = (fixture!("config"), Box::new(fixture!("snapshot")));
		#[extrinsic_call]
		_(RawOrigin::Root, config, snapshot);
		assert!(CurrentCore::<T>::exists());
	}

	#[benchmark]
	fn submit(s: Linear<1, 153>) {
		let mut update = setup::<T>(s);
		update.next_core = None;
		let slot = update.finality.as_ref().unwrap().finalized_header.slot;
		#[extrinsic_call]
		_(RawOrigin::Signed(whitelisted_caller()), Box::new(update));
		let latest = FinalizedBeaconState::<T>::get(LatestFinalizedBlockRoot::<T>::get()).unwrap();
		assert_eq!(latest.slot, slot);
	}

	#[benchmark]
	fn submit_with_next_core(s: Linear<1, 153>) {
		let update = setup::<T>(s);
		let epoch = CurrentCore::<T>::get().unwrap().epoch;
		#[extrinsic_call]
		submit(RawOrigin::Signed(whitelisted_caller()), Box::new(update));
		assert_eq!(CurrentCore::<T>::get().unwrap().epoch, epoch + 1);
	}
}
