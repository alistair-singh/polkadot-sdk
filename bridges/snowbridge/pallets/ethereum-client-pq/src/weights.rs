// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2023 Snowfork <hello@snowfork.com>
use frame_support::weights::Weight;

/// `s` is the number of signatures. Everything else is weighed at mainnet size.
pub trait WeightInfo {
	fn force_checkpoint() -> Weight;
	fn submit(s: u32) -> Weight;
	fn submit_with_next_core(s: u32) -> Weight;
}

/// For tests only.
impl WeightInfo for () {
	fn force_checkpoint() -> Weight {
		Weight::zero()
	}
	fn submit(_: u32) -> Weight {
		Weight::zero()
	}
	fn submit_with_next_core(_: u32) -> Weight {
		Weight::zero()
	}
}
