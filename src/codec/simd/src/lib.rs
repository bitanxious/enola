#![allow(
    clippy::cast_possible_truncation,
    clippy::inline_always,
    clippy::needless_range_loop
)]

#[inline(always)]
pub fn add_row_pair_i16(sums: &mut [i32], first: &[i16], one: i16, second: &[i16], other: i16) {
    let len = sums.len().min(first.len()).min(second.len());
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        unsafe {
            neon::add_row_pair_i16(&mut sums[..len], &first[..len], one, &second[..len], other);
        }
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            unsafe {
                avx2::add_row_pair_i16(&mut sums[..len], &first[..len], one, &second[..len], other);
            }
            return;
        }
    }
    #[allow(unreachable_code)]
    scalar::add_row_pair_i16(&mut sums[..len], &first[..len], one, &second[..len], other);
}

#[inline(always)]
pub fn add_live_quad_i16(sums: &mut [i32], rows: [&[i16]; 4], values: [i16; 4]) {
    let len = sums
        .len()
        .min(rows[0].len())
        .min(rows[1].len())
        .min(rows[2].len())
        .min(rows[3].len());
    let rows = [
        &rows[0][..len],
        &rows[1][..len],
        &rows[2][..len],
        &rows[3][..len],
    ];
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        unsafe { neon::add_live_quad_i16(&mut sums[..len], rows, values) };
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            unsafe { avx2::add_live_quad_i16(&mut sums[..len], rows, values) };
            return;
        }
    }
    #[allow(unreachable_code)]
    scalar::add_live_quad_i16(&mut sums[..len], rows, values);
}

#[inline(always)]
pub fn add_i32_slices(sums: &mut [i32], steps: &[i32]) {
    let len = sums.len().min(steps.len());
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        unsafe { neon::add_i32_slices(&mut sums[..len], &steps[..len]) };
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            unsafe { avx2::add_i32_slices(&mut sums[..len], &steps[..len]) };
            return;
        }
    }
    #[allow(unreachable_code)]
    scalar::add_i32_slices(&mut sums[..len], &steps[..len]);
}

#[inline(always)]
pub fn sat_add_i16_slices(sums: &mut [i16], steps: &[i16]) {
    let len = sums.len().min(steps.len());
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        unsafe { neon::sat_add_i16_slices(&mut sums[..len], &steps[..len]) };
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            unsafe { avx2::sat_add_i16_slices(&mut sums[..len], &steps[..len]) };
            return;
        }
    }
    #[allow(unreachable_code)]
    scalar::sat_add_i16_slices(&mut sums[..len], &steps[..len]);
}

#[inline(always)]
pub fn spread_out_64(sums: &mut [i32; 64], weights: &[i16; 64], scale: i32) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        unsafe { neon::spread_out_64(sums, weights, scale) };
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            unsafe { avx2::spread_out_64(sums, weights, scale) };
            return;
        }
    }
    #[allow(unreachable_code)]
    scalar::spread_out_64(sums, weights, scale);
}

#[inline(always)]
pub fn apply_facts_64(sums: &mut [i32; 64], entries: &[(u16, i16)], rows: &[[i16; 64]]) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        unsafe { neon::apply_facts_64(sums, entries, rows) };
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            unsafe { avx2::apply_facts_64(sums, entries, rows) };
            return;
        }
    }
    #[allow(unreachable_code)]
    scalar::apply_facts_64(sums, entries, rows);
}

mod scalar {
    #[inline(always)]
    pub(super) fn add_row_pair_i16(
        sums: &mut [i32],
        first: &[i16],
        one: i16,
        second: &[i16],
        other: i16,
    ) {
        for i in 0..sums.len() {
            let step = (i32::from(first[i]) * i32::from(one))
                .wrapping_add(i32::from(second[i]) * i32::from(other));
            sums[i] = sums[i].wrapping_add(step);
        }
    }

    #[inline(always)]
    pub(super) fn add_live_quad_i16(sums: &mut [i32], rows: [&[i16]; 4], values: [i16; 4]) {
        for i in 0..sums.len() {
            let step = rows[0][i]
                .wrapping_mul(values[0])
                .wrapping_add(rows[1][i].wrapping_mul(values[1]))
                .wrapping_add(rows[2][i].wrapping_mul(values[2]))
                .wrapping_add(rows[3][i].wrapping_mul(values[3]));
            sums[i] = sums[i].wrapping_add(i32::from(step));
        }
    }

    #[inline(always)]
    pub(super) fn add_i32_slices(sums: &mut [i32], steps: &[i32]) {
        for (sum, &step) in sums.iter_mut().zip(steps) {
            *sum = sum.wrapping_add(step);
        }
    }

    #[inline(always)]
    pub(super) fn sat_add_i16_slices(sums: &mut [i16], steps: &[i16]) {
        for (sum, &step) in sums.iter_mut().zip(steps) {
            *sum = sum.saturating_add(step);
        }
    }

    #[inline(always)]
    pub(super) fn spread_out_64(sums: &mut [i32; 64], weights: &[i16; 64], scale: i32) {
        for i in 0..64 {
            sums[i] = sums[i].wrapping_add(i32::from(weights[i]).wrapping_mul(scale));
        }
    }

    #[inline(always)]
    pub(super) fn apply_facts_64(sums: &mut [i32; 64], entries: &[(u16, i16)], rows: &[[i16; 64]]) {
        for &(row_idx, value) in entries {
            if let Some(row) = rows.get(usize::from(row_idx)) {
                let scale = i32::from(value);
                for i in 0..64 {
                    sums[i] = sums[i].wrapping_add(i32::from(row[i]).wrapping_mul(scale));
                }
            }
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use core::arch::aarch64::{
        vaddq_s32, vaddw_high_s16, vaddw_s16, vdup_n_s16, vdupq_n_s16, vdupq_n_s32, vget_low_s16,
        vld1q_s16, vld1q_s32, vmlal_high_s16, vmlal_s16, vmlaq_s16, vmlaq_s32, vmovl_high_s16,
        vmovl_s16, vmulq_s16, vqaddq_s16, vst1q_s16, vst1q_s32,
    };

    use super::scalar;

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn add_row_pair_i16(
        sums: &mut [i32],
        first: &[i16],
        one: i16,
        second: &[i16],
        other: i16,
    ) {
        let len = sums.len();
        let v_one_d = vdup_n_s16(one);
        let v_one_q = vdupq_n_s16(one);
        let v_other_d = vdup_n_s16(other);
        let v_other_q = vdupq_n_s16(other);
        let mut i = 0;
        while i + 8 <= len {
            unsafe {
                let f = vld1q_s16(first.as_ptr().add(i));
                let s = vld1q_s16(second.as_ptr().add(i));
                let mut lo = vld1q_s32(sums.as_ptr().add(i));
                let mut hi = vld1q_s32(sums.as_ptr().add(i + 4));
                lo = vmlal_s16(lo, vget_low_s16(f), v_one_d);
                hi = vmlal_high_s16(hi, f, v_one_q);
                lo = vmlal_s16(lo, vget_low_s16(s), v_other_d);
                hi = vmlal_high_s16(hi, s, v_other_q);
                vst1q_s32(sums.as_mut_ptr().add(i), lo);
                vst1q_s32(sums.as_mut_ptr().add(i + 4), hi);
            }
            i += 8;
        }
        if i < len {
            scalar::add_row_pair_i16(&mut sums[i..], &first[i..], one, &second[i..], other);
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn add_live_quad_i16(sums: &mut [i32], rows: [&[i16]; 4], values: [i16; 4]) {
        let len = sums.len();
        let v0 = vdupq_n_s16(values[0]);
        let v1 = vdupq_n_s16(values[1]);
        let v2 = vdupq_n_s16(values[2]);
        let v3 = vdupq_n_s16(values[3]);
        let mut i = 0;
        while i + 8 <= len {
            unsafe {
                let mut acc = vmulq_s16(vld1q_s16(rows[0].as_ptr().add(i)), v0);
                acc = vmlaq_s16(acc, vld1q_s16(rows[1].as_ptr().add(i)), v1);
                acc = vmlaq_s16(acc, vld1q_s16(rows[2].as_ptr().add(i)), v2);
                acc = vmlaq_s16(acc, vld1q_s16(rows[3].as_ptr().add(i)), v3);
                let lo = vaddw_s16(vld1q_s32(sums.as_ptr().add(i)), vget_low_s16(acc));
                let hi = vaddw_high_s16(vld1q_s32(sums.as_ptr().add(i + 4)), acc);
                vst1q_s32(sums.as_mut_ptr().add(i), lo);
                vst1q_s32(sums.as_mut_ptr().add(i + 4), hi);
            }
            i += 8;
        }
        if i < len {
            let tail = [&rows[0][i..], &rows[1][i..], &rows[2][i..], &rows[3][i..]];
            scalar::add_live_quad_i16(&mut sums[i..], tail, values);
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn add_i32_slices(sums: &mut [i32], steps: &[i32]) {
        let len = sums.len();
        let mut i = 0;
        while i + 8 <= len {
            unsafe {
                let a0 = vld1q_s32(sums.as_ptr().add(i));
                let a1 = vld1q_s32(sums.as_ptr().add(i + 4));
                let b0 = vld1q_s32(steps.as_ptr().add(i));
                let b1 = vld1q_s32(steps.as_ptr().add(i + 4));
                vst1q_s32(sums.as_mut_ptr().add(i), vaddq_s32(a0, b0));
                vst1q_s32(sums.as_mut_ptr().add(i + 4), vaddq_s32(a1, b1));
            }
            i += 8;
        }
        if i < len {
            scalar::add_i32_slices(&mut sums[i..], &steps[i..]);
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn sat_add_i16_slices(sums: &mut [i16], steps: &[i16]) {
        let len = sums.len();
        let mut i = 0;
        while i + 8 <= len {
            unsafe {
                let a = vld1q_s16(sums.as_ptr().add(i));
                let b = vld1q_s16(steps.as_ptr().add(i));
                vst1q_s16(sums.as_mut_ptr().add(i), vqaddq_s16(a, b));
            }
            i += 8;
        }
        if i < len {
            scalar::sat_add_i16_slices(&mut sums[i..], &steps[i..]);
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn spread_out_64(sums: &mut [i32; 64], weights: &[i16; 64], scale: i32) {
        let v_scale = vdupq_n_s32(scale);
        let mut i = 0;
        while i < 64 {
            unsafe {
                let w = vld1q_s16(weights.as_ptr().add(i));
                let lo = vmlaq_s32(
                    vld1q_s32(sums.as_ptr().add(i)),
                    vmovl_s16(vget_low_s16(w)),
                    v_scale,
                );
                let hi = vmlaq_s32(
                    vld1q_s32(sums.as_ptr().add(i + 4)),
                    vmovl_high_s16(w),
                    v_scale,
                );
                vst1q_s32(sums.as_mut_ptr().add(i), lo);
                vst1q_s32(sums.as_mut_ptr().add(i + 4), hi);
            }
            i += 8;
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn apply_facts_64(
        sums: &mut [i32; 64],
        entries: &[(u16, i16)],
        rows: &[[i16; 64]],
    ) {
        let mut part = 0;
        while part < 64 {
            unsafe {
                let mut a0 = vld1q_s32(sums.as_ptr().add(part));
                let mut a1 = vld1q_s32(sums.as_ptr().add(part + 4));
                let mut a2 = vld1q_s32(sums.as_ptr().add(part + 8));
                let mut a3 = vld1q_s32(sums.as_ptr().add(part + 12));
                for &(row_idx, value) in entries {
                    if let Some(row) = rows.get(usize::from(row_idx)) {
                        let vd = vdup_n_s16(value);
                        let vq = vdupq_n_s16(value);
                        let w0 = vld1q_s16(row.as_ptr().add(part));
                        let w1 = vld1q_s16(row.as_ptr().add(part + 8));
                        a0 = vmlal_s16(a0, vget_low_s16(w0), vd);
                        a1 = vmlal_high_s16(a1, w0, vq);
                        a2 = vmlal_s16(a2, vget_low_s16(w1), vd);
                        a3 = vmlal_high_s16(a3, w1, vq);
                    }
                }
                vst1q_s32(sums.as_mut_ptr().add(part), a0);
                vst1q_s32(sums.as_mut_ptr().add(part + 4), a1);
                vst1q_s32(sums.as_mut_ptr().add(part + 8), a2);
                vst1q_s32(sums.as_mut_ptr().add(part + 12), a3);
            }
            part += 16;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[allow(clippy::cast_ptr_alignment)]
mod avx2 {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_add_epi16, _mm_loadu_si128, _mm_mullo_epi16, _mm_set1_epi16,
        _mm256_add_epi32, _mm256_adds_epi16, _mm256_cvtepi16_epi32, _mm256_loadu_si256,
        _mm256_mullo_epi32, _mm256_set1_epi32, _mm256_storeu_si256,
    };

    use super::scalar;

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn add_row_pair_i16(
        sums: &mut [i32],
        first: &[i16],
        one: i16,
        second: &[i16],
        other: i16,
    ) {
        let len = sums.len();
        let v_one = _mm256_set1_epi32(i32::from(one));
        let v_other = _mm256_set1_epi32(i32::from(other));
        let mut i = 0;
        while i + 8 <= len {
            unsafe {
                let f =
                    _mm256_cvtepi16_epi32(_mm_loadu_si128(first.as_ptr().add(i).cast::<__m128i>()));
                let s = _mm256_cvtepi16_epi32(_mm_loadu_si128(
                    second.as_ptr().add(i).cast::<__m128i>(),
                ));
                let acc = _mm256_loadu_si256(sums.as_ptr().add(i).cast::<__m256i>());
                let prod =
                    _mm256_add_epi32(_mm256_mullo_epi32(f, v_one), _mm256_mullo_epi32(s, v_other));
                _mm256_storeu_si256(
                    sums.as_mut_ptr().add(i).cast::<__m256i>(),
                    _mm256_add_epi32(acc, prod),
                );
            }
            i += 8;
        }
        if i < len {
            scalar::add_row_pair_i16(&mut sums[i..], &first[i..], one, &second[i..], other);
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn add_live_quad_i16(sums: &mut [i32], rows: [&[i16]; 4], values: [i16; 4]) {
        let len = sums.len();
        let v0 = _mm_set1_epi16(values[0]);
        let v1 = _mm_set1_epi16(values[1]);
        let v2 = _mm_set1_epi16(values[2]);
        let v3 = _mm_set1_epi16(values[3]);
        let mut i = 0;
        while i + 8 <= len {
            unsafe {
                let r0 = _mm_mullo_epi16(
                    _mm_loadu_si128(rows[0].as_ptr().add(i).cast::<__m128i>()),
                    v0,
                );
                let r1 = _mm_mullo_epi16(
                    _mm_loadu_si128(rows[1].as_ptr().add(i).cast::<__m128i>()),
                    v1,
                );
                let r2 = _mm_mullo_epi16(
                    _mm_loadu_si128(rows[2].as_ptr().add(i).cast::<__m128i>()),
                    v2,
                );
                let r3 = _mm_mullo_epi16(
                    _mm_loadu_si128(rows[3].as_ptr().add(i).cast::<__m128i>()),
                    v3,
                );
                let step = _mm_add_epi16(_mm_add_epi16(r0, r1), _mm_add_epi16(r2, r3));
                let wide = _mm256_cvtepi16_epi32(step);
                let acc = _mm256_loadu_si256(sums.as_ptr().add(i).cast::<__m256i>());
                _mm256_storeu_si256(
                    sums.as_mut_ptr().add(i).cast::<__m256i>(),
                    _mm256_add_epi32(acc, wide),
                );
            }
            i += 8;
        }
        if i < len {
            let tail = [&rows[0][i..], &rows[1][i..], &rows[2][i..], &rows[3][i..]];
            scalar::add_live_quad_i16(&mut sums[i..], tail, values);
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn add_i32_slices(sums: &mut [i32], steps: &[i32]) {
        let len = sums.len();
        let mut i = 0;
        while i + 8 <= len {
            unsafe {
                let a = _mm256_loadu_si256(sums.as_ptr().add(i).cast::<__m256i>());
                let b = _mm256_loadu_si256(steps.as_ptr().add(i).cast::<__m256i>());
                _mm256_storeu_si256(
                    sums.as_mut_ptr().add(i).cast::<__m256i>(),
                    _mm256_add_epi32(a, b),
                );
            }
            i += 8;
        }
        if i < len {
            scalar::add_i32_slices(&mut sums[i..], &steps[i..]);
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn sat_add_i16_slices(sums: &mut [i16], steps: &[i16]) {
        let len = sums.len();
        let mut i = 0;
        while i + 16 <= len {
            unsafe {
                let a = _mm256_loadu_si256(sums.as_ptr().add(i).cast::<__m256i>());
                let b = _mm256_loadu_si256(steps.as_ptr().add(i).cast::<__m256i>());
                _mm256_storeu_si256(
                    sums.as_mut_ptr().add(i).cast::<__m256i>(),
                    _mm256_adds_epi16(a, b),
                );
            }
            i += 16;
        }
        if i < len {
            scalar::sat_add_i16_slices(&mut sums[i..], &steps[i..]);
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn spread_out_64(sums: &mut [i32; 64], weights: &[i16; 64], scale: i32) {
        let v_scale = _mm256_set1_epi32(scale);
        let mut i = 0;
        while i < 64 {
            unsafe {
                let w = _mm256_cvtepi16_epi32(_mm_loadu_si128(
                    weights.as_ptr().add(i).cast::<__m128i>(),
                ));
                let acc = _mm256_loadu_si256(sums.as_ptr().add(i).cast::<__m256i>());
                let next = _mm256_add_epi32(acc, _mm256_mullo_epi32(w, v_scale));
                _mm256_storeu_si256(sums.as_mut_ptr().add(i).cast::<__m256i>(), next);
            }
            i += 8;
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn apply_facts_64(
        sums: &mut [i32; 64],
        entries: &[(u16, i16)],
        rows: &[[i16; 64]],
    ) {
        let mut part = 0;
        while part < 64 {
            unsafe {
                let mut a0 = _mm256_loadu_si256(sums.as_ptr().add(part).cast::<__m256i>());
                let mut a1 = _mm256_loadu_si256(sums.as_ptr().add(part + 8).cast::<__m256i>());
                for &(row_idx, value) in entries {
                    if let Some(row) = rows.get(usize::from(row_idx)) {
                        let v_val = _mm256_set1_epi32(i32::from(value));
                        let w0 = _mm256_cvtepi16_epi32(_mm_loadu_si128(
                            row.as_ptr().add(part).cast::<__m128i>(),
                        ));
                        let w1 = _mm256_cvtepi16_epi32(_mm_loadu_si128(
                            row.as_ptr().add(part + 8).cast::<__m128i>(),
                        ));
                        a0 = _mm256_add_epi32(a0, _mm256_mullo_epi32(w0, v_val));
                        a1 = _mm256_add_epi32(a1, _mm256_mullo_epi32(w1, v_val));
                    }
                }
                _mm256_storeu_si256(sums.as_mut_ptr().add(part).cast::<__m256i>(), a0);
                _mm256_storeu_si256(sums.as_mut_ptr().add(part + 8).cast::<__m256i>(), a1);
            }
            part += 16;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn i16(&mut self) -> i16 {
            self.next() as i16
        }

        fn i32(&mut self) -> i32 {
            self.next() as i32
        }
    }

    #[test]
    fn differential_add_row_pair_matches_scalar_bit_exact() {
        let mut rng = Rng(0x1122_3344_5566_7788);
        for len in [0, 1, 7, 8, 15, 24, 32, 48, 64, 128] {
            for _ in 0..32 {
                let first: Vec<i16> = (0..len).map(|_| rng.i16()).collect();
                let second: Vec<i16> = (0..len).map(|_| rng.i16()).collect();
                let init: Vec<i32> = (0..len).map(|_| rng.i32()).collect();
                for (one, other) in [
                    (rng.i16(), rng.i16()),
                    (i16::MIN, i16::MIN),
                    (i16::MAX, i16::MIN),
                    (0, 0),
                ] {
                    let mut got = init.clone();
                    let mut want = init.clone();
                    add_row_pair_i16(&mut got, &first, one, &second, other);
                    scalar::add_row_pair_i16(&mut want, &first, one, &second, other);
                    assert_eq!(got, want);
                }
            }
        }
    }

    #[test]
    fn differential_add_live_quad_matches_scalar_bit_exact() {
        let mut rng = Rng(0x99aa_bbcc_ddee_ff01);
        for len in [0, 3, 8, 24, 32, 48, 64] {
            for _ in 0..32 {
                let r0: Vec<i16> = (0..len).map(|_| rng.i16()).collect();
                let r1: Vec<i16> = (0..len).map(|_| rng.i16()).collect();
                let r2: Vec<i16> = (0..len).map(|_| rng.i16()).collect();
                let r3: Vec<i16> = (0..len).map(|_| rng.i16()).collect();
                let init: Vec<i32> = (0..len).map(|_| rng.i32()).collect();
                for values in [
                    [rng.i16(), rng.i16(), rng.i16(), rng.i16()],
                    [i16::MIN, i16::MAX, i16::MIN, i16::MAX],
                    [255, 255, 255, 255],
                    [0, 0, 0, 0],
                ] {
                    let mut got = init.clone();
                    let mut want = init.clone();
                    add_live_quad_i16(&mut got, [&r0, &r1, &r2, &r3], values);
                    scalar::add_live_quad_i16(&mut want, [&r0, &r1, &r2, &r3], values);
                    assert_eq!(got, want);
                }
            }
        }
    }

    #[test]
    fn differential_add_and_sat_add_match_scalar_bit_exact() {
        let mut rng = Rng(0x1357_2468_ace0_bdf1);
        for len in [0, 1, 7, 8, 15, 16, 24, 32, 64, 128] {
            let mut got32: Vec<i32> = (0..len).map(|_| rng.i32()).collect();
            let mut want32 = got32.clone();
            let steps32: Vec<i32> = (0..len).map(|_| rng.i32()).collect();
            add_i32_slices(&mut got32, &steps32);
            scalar::add_i32_slices(&mut want32, &steps32);
            assert_eq!(got32, want32);

            let mut got16: Vec<i16> = (0..len).map(|_| rng.i16()).collect();
            let mut want16 = got16.clone();
            let steps16: Vec<i16> = (0..len).map(|_| rng.i16()).collect();
            sat_add_i16_slices(&mut got16, &steps16);
            scalar::sat_add_i16_slices(&mut want16, &steps16);
            assert_eq!(got16, want16);
        }
    }

    #[test]
    fn differential_spread_out_and_apply_facts_match_scalar_bit_exact() {
        let mut rng = Rng(0xfeed_face_cafe_babe);
        let rows: Vec<[i16; 64]> = (0..448)
            .map(|_| std::array::from_fn(|_| rng.i16()))
            .collect();
        for _ in 0..32 {
            let mut got: [i32; 64] = std::array::from_fn(|_| rng.i32());
            let mut want = got;
            let weights: [i16; 64] = std::array::from_fn(|_| rng.i16());
            let scale = rng.i32();
            spread_out_64(&mut got, &weights, scale);
            scalar::spread_out_64(&mut want, &weights, scale);
            assert_eq!(got, want);

            let entries: Vec<(u16, i16)> = (0..120)
                .map(|_| ((rng.next() % 448) as u16, rng.i16()))
                .collect();
            apply_facts_64(&mut got, &entries, &rows);
            scalar::apply_facts_64(&mut want, &entries, &rows);
            assert_eq!(got, want);
        }
    }
}
