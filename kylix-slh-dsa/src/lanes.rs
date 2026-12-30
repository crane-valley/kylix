//! F, PRF and H of the SHAKE sets are one permutation each: their input is a
//! whole number of words and at most 128 bytes. WOTS+ digits and FORS indices
//! steer the batching below and are public (docs/adr/0005).

use crate::address::{Address, AdrsType};
use crate::hash::MAX_N;
use crate::params::common::W;
use core::ops::Range;
use kylix_core::lanes::{Engine, State};
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use zeroize::Zeroizing;

/// Keeps `HashSuite::is_shake` out of reach of downstream suites, whose own
/// F, PRF and H must be called even when they wrap a SHAKE suite.
pub struct Internal;

const RATE_WORDS: usize = 136 / 8;
const ADRS_WORDS: usize = 32 / 8;

macro_rules! on_widest_engine {
    (|$engine:ident| $body:expr) => {
        if let Some($engine) = Engine::<8>::detect() {
            $body;
            true
        } else if let Some($engine) = Engine::<4>::detect() {
            $body;
            true
        } else if let Some($engine) = Engine::<2>::detect().filter(|engine| engine.is_extended()) {
            $body;
            true
        } else {
            false
        }
    };
}

fn word(bytes: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(core::array::from_fn(|j| bytes[8 * i + j]))
}

fn load<const L: usize>(words: &mut [[u64; L]], lane: usize, node: &[u8]) {
    for (i, dst) in words.iter_mut().take(node.len() / 8).enumerate() {
        dst[lane] = word(node, i);
    }
}

fn store<const L: usize>(words: &[[u64; L]], lane: usize, node: &mut [u8]) {
    for (dst, src) in node.chunks_exact_mut(8).zip(words) {
        dst.copy_from_slice(&src[lane].to_le_bytes());
    }
}

fn adrs_tail(high: u32, low: u32) -> u64 {
    (u64::from(high) << 32 | u64::from(low)).swap_bytes()
}

struct Hasher<'a, const L: usize> {
    engine: Engine<L>,
    state: State<L>,
    pk_seed: &'a [u8],
    node_words: usize,
}

impl<'a, const L: usize> Hasher<'a, L> {
    fn new(engine: Engine<L>, pk_seed: &'a [u8]) -> Self {
        assert!(matches!(pk_seed.len(), 16 | 24 | 32));
        Self {
            engine,
            state: State::new(),
            pk_seed,
            node_words: pk_seed.len() / 8,
        }
    }

    fn output(&self) -> &[[u64; L]] {
        &self.state.words[..self.node_words]
    }

    fn message(&mut self) -> &mut [[u64; L]] {
        &mut self.state.words[self.node_words + ADRS_WORDS..RATE_WORDS]
    }

    fn output_to_message(&mut self, i: usize) {
        let start = (1 + i) * self.node_words + ADRS_WORDS;
        self.state.words.copy_within(..self.node_words, start);
    }

    fn hash(&mut self, adrs: &Address, tails: [u64; L], nodes: usize) {
        let n = self.node_words;
        let words = &mut self.state.words;
        for (i, dst) in words[..n].iter_mut().enumerate() {
            *dst = [word(self.pk_seed, i); L];
        }
        for (i, dst) in words[n..n + 3].iter_mut().enumerate() {
            *dst = [word(adrs.as_bytes(), i); L];
        }
        words[n + 3] = tails;
        let end = (1 + nodes) * n + ADRS_WORDS;
        words[end..].fill([0; L]);
        words[end] = [0x1F; L];
        for padding in &mut words[RATE_WORDS - 1] {
            *padding |= 1 << 63;
        }
        self.engine.permute(&mut self.state);
    }

    fn prf(&mut self, sk_seed: &[u8], adrs: &Address, tails: [u64; L]) {
        let n = self.node_words;
        for (i, dst) in self.message()[..n].iter_mut().enumerate() {
            *dst = [word(sk_seed, i); L];
        }
        self.hash(adrs, tails, 1);
    }

    fn chains(
        &mut self,
        out: &mut [u8],
        adrs: &Address,
        steps: impl Fn(usize) -> Range<u32>,
        mut start: impl FnMut(usize, usize, &mut [[u64; L]]),
    ) {
        struct Chain<'a> {
            end: &'a mut [u8],
            index: u32,
            steps: Range<u32>,
        }
        let mut waiting = out.chunks_exact_mut(8 * self.node_words).enumerate();
        let mut lanes: [Option<Chain>; L] = core::array::from_fn(|_| None);
        loop {
            self.output_to_message(0);
            let mut tails = [0; L];
            let mut idle = true;
            for (l, lane) in lanes.iter_mut().enumerate() {
                while lane.is_none() {
                    let Some((i, end)) = waiting.next() else {
                        break;
                    };
                    start(i, l, self.message());
                    let steps = steps(i);
                    if steps.is_empty() {
                        store(self.message(), l, end);
                    } else {
                        let index = i as u32;
                        *lane = Some(Chain { end, index, steps });
                    }
                }
                if let Some(chain) = lane {
                    tails[l] = adrs_tail(chain.index, chain.steps.start);
                    chain.steps.start += 1;
                    idle = false;
                }
            }
            if idle {
                return;
            }
            self.hash(adrs, tails, 1);
            for (l, lane) in lanes.iter_mut().enumerate() {
                if let Some(chain) = lane.take_if(|chain| chain.steps.is_empty()) {
                    store(self.output(), l, chain.end);
                }
            }
        }
    }

    fn fors_sk(&mut self, sk_seed: &[u8], adrs: &Address, leaves: [u32; L]) {
        let sk_adrs = adrs.with_type(AdrsType::ForsPrf);
        self.prf(sk_seed, &sk_adrs, leaves.map(|i| adrs_tail(0, i)));
    }

    fn fors_node(&mut self, sk_seed: &[u8], adrs: &Address, index: [u32; L], height: u32) {
        let node_adrs = adrs.with_type(AdrsType::ForsTree);
        let tails = index.map(|i| adrs_tail(height, i));
        if height == 0 {
            self.fors_sk(sk_seed, adrs, index);
            self.output_to_message(0);
            self.hash(&node_adrs, tails, 1);
        } else {
            let n = self.node_words;
            let mut left = Zeroizing::new([[0u64; L]; MAX_N / 8]);
            self.fors_node(sk_seed, adrs, index.map(|i| 2 * i), height - 1);
            left[..n].copy_from_slice(self.output());
            self.fors_node(sk_seed, adrs, index.map(|i| 2 * i + 1), height - 1);
            self.output_to_message(1);
            self.message()[..n].copy_from_slice(&left[..n]);
            self.hash(&node_adrs, tails, 2);
        }
    }

    fn fors_sign(&mut self, trees: &mut [u8], leaves: &[u32], sk_seed: &[u8], adrs: &Address) {
        let leaf = |l: usize| leaves[l.min(leaves.len() - 1)];
        let tree_len = trees.len() / leaves.len();
        for part in 0..tree_len / (8 * self.node_words) {
            if part == 0 {
                self.fors_sk(sk_seed, adrs, core::array::from_fn(leaf));
            } else {
                let height = part as u32 - 1;
                let sibling = |l| (leaf(l) >> height) ^ 1;
                self.fors_node(sk_seed, adrs, core::array::from_fn(sibling), height);
            }
            for (l, tree) in trees.chunks_exact_mut(tree_len).enumerate() {
                store(
                    self.output(),
                    l,
                    &mut tree[part * 8 * self.node_words..][..8 * self.node_words],
                );
            }
        }
    }

    fn fors_roots(&mut self, roots: &mut [u8], trees: &[u8], leaves: &[u32], adrs: &Address) {
        let node_adrs = adrs.with_type(AdrsType::ForsTree);
        let len = 8 * self.node_words;
        let tree_len = trees.len() / leaves.len();
        for height in 0..(tree_len / len) as u32 {
            let nodes = if height == 0 { 1 } else { 2 };
            if height > 0 {
                self.output_to_message(0);
                self.output_to_message(1);
            }
            let mut tails = [0; L];
            for (l, (tree, leaf)) in trees.chunks_exact(tree_len).zip(leaves).enumerate() {
                let element = &tree[height as usize * len..][..len];
                let sibling_is_right = height > 0 && (leaf >> (height - 1)) & 1 == 0;
                let side = usize::from(sibling_is_right) * self.node_words;
                load(&mut self.message()[side..], l, element);
                tails[l] = adrs_tail(height, leaf >> height);
            }
            self.hash(&node_adrs, tails, nodes);
        }
        for (l, root) in roots.chunks_exact_mut(len).enumerate() {
            store(self.output(), l, root);
        }
    }
}

pub(crate) fn wots_generate(
    out: &mut [u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
    steps: impl Fn(usize) -> u32,
) -> bool {
    fn run<const L: usize>(
        engine: Engine<L>,
        out: &mut [u8],
        sk_seed: &[u8],
        pk_seed: &[u8],
        adrs: &Address,
        steps: impl Fn(usize) -> u32,
    ) {
        let sk_adrs = adrs.with_type(AdrsType::WotsPrf);
        // Secret elements stay in this wiped state until a lane takes them.
        let mut elements = Hasher::new(engine, pk_seed);
        Hasher::new(engine, pk_seed).chains(
            out,
            adrs,
            |i| 0..steps(i),
            |i, lane, message| {
                if i % L == 0 {
                    let tails = core::array::from_fn(|l| adrs_tail((i + l) as u32, 0));
                    elements.prf(sk_seed, &sk_adrs, tails);
                }
                for (dst, src) in message.iter_mut().zip(elements.output()) {
                    dst[lane] = src[i % L];
                }
            },
        );
    }
    on_widest_engine!(|engine| run(engine, out, sk_seed, pk_seed, adrs, steps))
}

pub(crate) fn wots_complete(
    out: &mut [u8],
    sig: &[u8],
    digits: &[u32],
    pk_seed: &[u8],
    adrs: &Address,
) -> bool {
    on_widest_engine!(|engine| {
        let n = pk_seed.len();
        Hasher::new(engine, pk_seed).chains(
            out,
            adrs,
            |i| digits[i]..W as u32 - 1,
            |i, lane, message| load(message, lane, &sig[i * n..][..n]),
        );
    })
}

pub(crate) fn fors_sign(
    out: &mut [u8],
    leaves: &[u32],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
) -> bool {
    fn run<const L: usize>(
        engine: Engine<L>,
        out: &mut [u8],
        leaves: &[u32],
        sk_seed: &[u8],
        pk_seed: &[u8],
        adrs: &Address,
    ) {
        let batch_len = L * (out.len() / leaves.len());
        #[cfg(feature = "parallel")]
        let batches = out.par_chunks_mut(batch_len).zip(leaves.par_chunks(L));
        #[cfg(not(feature = "parallel"))]
        let batches = out.chunks_mut(batch_len).zip(leaves.chunks(L));
        batches.for_each(|(trees, leaves)| {
            Hasher::new(engine, pk_seed).fors_sign(trees, leaves, sk_seed, adrs);
        });
    }
    on_widest_engine!(|engine| run(engine, out, leaves, sk_seed, pk_seed, adrs))
}

pub(crate) fn fors_roots(
    roots: &mut [u8],
    sig: &[u8],
    leaves: &[u32],
    pk_seed: &[u8],
    adrs: &Address,
) -> bool {
    fn run<const L: usize>(
        engine: Engine<L>,
        roots: &mut [u8],
        sig: &[u8],
        leaves: &[u32],
        pk_seed: &[u8],
        adrs: &Address,
    ) {
        let mut hasher = Hasher::new(engine, pk_seed);
        let batch_len = L * (sig.len() / leaves.len());
        for ((roots, trees), leaves) in roots
            .chunks_mut(L * pk_seed.len())
            .zip(sig.chunks(batch_len))
            .zip(leaves.chunks(L))
        {
            hasher.fors_roots(roots, trees, leaves, adrs);
        }
    }
    on_widest_engine!(|engine| run(engine, roots, sig, leaves, pk_seed, adrs))
}
