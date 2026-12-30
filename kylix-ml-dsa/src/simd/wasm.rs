#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![cfg_attr(not(target_feature = "simd128"), allow(dead_code))]

#[cfg(target_arch = "wasm32")]
use core::arch::wasm32::*;

use crate::poly::N;
use crate::reduce::{Q, QINV};

#[cfg(target_arch = "wasm32")]
#[target_feature(enable = "simd128")]
#[inline]
pub unsafe fn montgomery_mul_4x(a: v128, b: v128) -> v128 {
    let q = i32x4_splat(Q);
    let qinv = i32x4_splat(QINV);

    let ab_lo = i64x2_extmul_low_i32x4(a, b);
    let ab_hi = i64x2_extmul_high_i32x4(a, b);

    let ab_32 = i32x4_shuffle::<0, 2, 4, 6>(ab_lo, ab_hi);

    let t = i32x4_mul(ab_32, qinv);

    let tq_lo = i64x2_extmul_low_i32x4(t, q);
    let tq_hi = i64x2_extmul_high_i32x4(t, q);

    let diff_lo = i64x2_sub(ab_lo, tq_lo);
    let diff_hi = i64x2_sub(ab_hi, tq_hi);

    let result_lo = i64x2_shr(diff_lo, 32);
    let result_hi = i64x2_shr(diff_hi, 32);

    i32x4_shuffle::<0, 2, 4, 6>(result_lo, result_hi)
}

#[cfg(target_arch = "wasm32")]
#[target_feature(enable = "simd128")]
pub unsafe fn pointwise_mul(r: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    for i in (0..N).step_by(4) {
        let va = v128_load(a.as_ptr().add(i).cast());
        let vb = v128_load(b.as_ptr().add(i).cast());

        let vr = montgomery_mul_4x(va, vb);

        v128_store(r.as_mut_ptr().add(i).cast(), vr);
    }
}

#[cfg(target_arch = "wasm32")]
#[target_feature(enable = "simd128")]
pub unsafe fn pointwise_mul_acc(r: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    for i in (0..N).step_by(4) {
        let va = v128_load(a.as_ptr().add(i).cast());
        let vb = v128_load(b.as_ptr().add(i).cast());
        let vr_old = v128_load(r.as_ptr().add(i).cast());

        let product = montgomery_mul_4x(va, vb);
        let vr_new = i32x4_add(vr_old, product);

        v128_store(r.as_mut_ptr().add(i).cast(), vr_new);
    }
}

#[allow(dead_code)]
#[cfg(target_arch = "wasm32")]
#[target_feature(enable = "simd128")]
pub unsafe fn poly_add(r: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    for i in (0..N).step_by(4) {
        let va = v128_load(a.as_ptr().add(i).cast());
        let vb = v128_load(b.as_ptr().add(i).cast());

        let vr = i32x4_add(va, vb);

        v128_store(r.as_mut_ptr().add(i).cast(), vr);
    }
}

#[allow(dead_code)]
#[cfg(target_arch = "wasm32")]
#[target_feature(enable = "simd128")]
pub unsafe fn poly_sub(r: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    for i in (0..N).step_by(4) {
        let va = v128_load(a.as_ptr().add(i).cast());
        let vb = v128_load(b.as_ptr().add(i).cast());

        let vr = i32x4_sub(va, vb);

        v128_store(r.as_mut_ptr().add(i).cast(), vr);
    }
}

#[allow(dead_code)]
#[cfg(target_arch = "wasm32")]
#[target_feature(enable = "simd128")]
pub unsafe fn caddq_wasm(a: &mut [i32; N]) {
    let q = i32x4_splat(Q);

    for i in (0..N).step_by(4) {
        let va = v128_load(a.as_ptr().add(i).cast());

        let mask = i32x4_shr(va, 31);

        let add = v128_and(q, mask);
        let vr = i32x4_add(va, add);

        v128_store(a.as_mut_ptr().add(i).cast(), vr);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {}
