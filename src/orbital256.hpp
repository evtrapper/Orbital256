/***********************************************************************
 *  Orbital-256 by MORFMOD
 *  Copyright (c) 2026 MORFMOD.  MIT License.
 *
 *  orbital256.hpp  -  Hash, key derivation and authenticated encryption.
 **********************************************************************/

#ifndef MORFMOD_ORBITAL256_HPP_INCLUDED
#define MORFMOD_ORBITAL256_HPP_INCLUDED

#include "require23.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

#ifdef _OPENMP
#include <omp.h>
#endif

namespace orbital2
{

static_assert(std::endian::native == std::endian::little,
              "Orbital-256 requires a little-endian host");

struct StripInfo
{
    uint8_t row;
    uint8_t first;
    uint8_t count;
};

consteval std::array<StripInfo, 128> make_strip_lut()
{
    constexpr std::array<uint8_t, 10> strips = { 4, 10, 14, 17, 19, 19, 17, 14, 10, 4 };
    std::array<StripInfo, 128> lut {};
    uint8_t first = 0;
    for (uint8_t r = 0; r < 10; ++r)
    {
        for (uint8_t k = 0; k < strips[r]; ++k)
        {
            lut[first + k] = { r, first, strips[r] };
        }
        first += strips[r];
    }
    return lut;
}

inline constexpr std::array<StripInfo, 128> Y_TO_STRIP = make_strip_lut();

inline uint64_t mix64(uint64_t a, uint64_t b) noexcept
{
    const uint64_t x = a ^ 0x9e3779b97f4a7c15ULL;
    const uint64_t y = b ^ 0xbf58476d1ce4e5b9ULL;
    uint64_t lo = 0;
    uint64_t hi = 0;
#if defined(_MSC_VER) && !defined(__clang__)
    lo = _umul128(x, y, &hi);
#else
    const __uint128_t p = static_cast<__uint128_t>(x) * static_cast<__uint128_t>(y);
    lo = static_cast<uint64_t>(p);
    hi = static_cast<uint64_t>(p >> 64);
#endif
    return (lo ^ std::rotl(hi, 29)) + (x ^ std::rotr(y, 17));
}

template <typename T>
inline void ct_barrier(T &v) noexcept
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : "+r"(v));
#else
    volatile T tmp = v;
    v = tmp;
#endif
}

inline void ct_mem_barrier(const void *p) noexcept
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#else
    (void)p;
    _ReadWriteBarrier();
#endif
}

inline uint64_t ct_eq_mask(uint8_t a, uint8_t b) noexcept
{
    const uint64_t d = static_cast<uint64_t>(a ^ b);
    const uint64_t nz = (d | (~d + 1ULL)) >> 63;
    return nz - 1ULL;
}

inline uint32_t ct_lt_mask_u32(uint32_t a, uint32_t b) noexcept
{
    return 0U - ((a - b) >> 31);
}

inline void secure_zero(void *ptr, size_t len) noexcept
{
    volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
    for (size_t i = 0; i < len; ++i)
    {
        p[i] = 0;
    }
}

struct Digest256
{
    std::array<uint64_t, 4> w {};
    bool operator==(const Digest256 &) const = default;
};

inline uint64_t ct_equal_mask(const Digest256 &a, const Digest256 &b) noexcept
{
    uint64_t diff = 0;
    for (size_t i = 0; i < 4; ++i)
    {
        diff |= (a.w[i] ^ b.w[i]);
    }
    ct_barrier(diff);
    uint64_t mask = ((diff | (~diff + 1ULL)) >> 63) - 1ULL;
    ct_barrier(mask);
    return mask;
}

inline bool ct_equal(const Digest256 &a, const Digest256 &b) noexcept
{
    return ct_equal_mask(a, b) != 0ULL;
}

struct Sphere
{
    std::array<uint64_t, 128> cells {};
    uint16_t y_phase {};
    uint16_t lon_phase {};

    inline uint8_t active_cell() const noexcept
    {
        const StripInfo s = Y_TO_STRIP[y_phase >> 9];
        uint32_t idx =
            (static_cast<uint32_t>(lon_phase) * s.count + ((s.row & 1U) ? 32768U : 0U)) >> 16;
        if (idx >= s.count)
        {
            idx -= s.count;
        }
        return static_cast<uint8_t>(s.first + idx);
    }

    inline uint8_t active_cell_ct() const noexcept
    {
        constexpr std::array<uint8_t, 10> strips = { 4, 10, 14, 17, 19, 19, 17, 14, 10, 4 };
        const uint32_t y_bin = static_cast<uint32_t>(y_phase >> 9);
        uint32_t row = 0, first = 0, count = 0;
        uint32_t acc = 0;
        for (uint32_t r = 0; r < 10; ++r)
        {
            const uint32_t c = strips[r];
            const uint32_t hi = acc + c;
            const uint32_t m = (~ct_lt_mask_u32(y_bin, acc)) & ct_lt_mask_u32(y_bin, hi);
            row |= (r & m);
            first |= (acc & m);
            count |= (c & m);
            acc = hi;
        }
        uint32_t idx = (static_cast<uint32_t>(lon_phase) * count + ((row & 1U) << 15)) >> 16;
        const uint32_t ge = ~ct_lt_mask_u32(idx, count);
        idx -= (count & ge);
        return static_cast<uint8_t>(first + idx);
    }

    inline uint64_t read_ct(uint8_t target) const noexcept
    {
        uint64_t val = 0;
        for (size_t i = 0; i < 128; ++i)
        {
            val |= (cells[i] & ct_eq_mask(static_cast<uint8_t>(i), target));
        }
        return val;
    }

    inline void write_ct(uint8_t target, uint64_t new_val) noexcept
    {
        for (size_t i = 0; i < 128; ++i)
        {
            const uint64_t m = ct_eq_mask(static_cast<uint8_t>(i), target);
            cells[i] = (cells[i] & ~m) | (new_val & m);
        }
    }
};

enum class StepMode
{
    Fast,
    CT,
    Sweep
};

/* Orbital-256 hash state */

class Orbital256
{
    typedef std::array<uint64_t, 128> Block1K;

public:
    static constexpr size_t DEFAULT_MIX_STEPS = 32;
    static constexpr uint32_t DEFAULT_MEMHARD_KIB = 65536; // 64 MiB
    static constexpr uint32_t DEFAULT_MEMHARD_PASSES = 4;

    Orbital256()
    {
        reset();
    }

    ~Orbital256()
    {
        wipe();
    }

    void wipe() noexcept
    {
        secure_zero(&outer_, sizeof(outer_));
        secure_zero(&inner_, sizeof(inner_));
        secure_zero(&acc_, sizeof(acc_));
        secure_zero(&buf_, sizeof(buf_));
    }

    void reset() noexcept
    {
        for (size_t i = 0; i < 128; ++i)
        {
            outer_.cells[i] = mix64(0x10001ULL + i, (i * i) ^ 0x517cc1b727220a95ULL);
            inner_.cells[i] = mix64(0x20002ULL + i, (i * i) ^ 0x2545f4914f6cdd1dULL);
        }
        outer_.y_phase = 0x1337;
        outer_.lon_phase = 0x2A10;
        inner_.y_phase = 0xBEEF;
        inner_.lon_phase = 0x4120;
        acc_ = { 0x243f6a8885a308d3ULL, 0x13198a2e03707344ULL, 0xa4093822299f31d0ULL,
                 0x082efa98ec4e6c89ULL };
        step_id_ = 0;
        buf_len_ = 0;
        total_bytes_ = 0;
    }

    inline void raw_step(uint64_t m0 = 0, uint64_t m1 = 0, uint64_t m2 = 0,
                         uint64_t m3 = 0) noexcept
    {
        const uint8_t i_out = outer_.active_cell();
        const uint8_t i_in = inner_.active_cell();

        const uint64_t c_out = outer_.cells[i_out];
        const uint64_t c_in = inner_.cells[i_in];

        const uint64_t t0 = mix64(c_out ^ m0, (c_in + m1) ^ step_id_);
        const uint64_t t1 = mix64(c_in ^ m2, (c_out + m3) ^ acc_[step_id_ & 3]);

        outer_.cells[i_out] = std::rotl(c_out + t0, 23) ^ t1;
        inner_.cells[i_in] = std::rotr(c_in ^ t1, 31) + t0;

        step_common(t0, t1, m0, m1, m2, m3);
#ifdef ORBITAL_TRACE_STEP
        ORBITAL_TRACE_STEP(m0, m1, m2, m3, t0, t1, step_id_, outer_, inner_, acc_);
#endif
    }

    inline void raw_step_ct(uint64_t m0 = 0, uint64_t m1 = 0, uint64_t m2 = 0,
                            uint64_t m3 = 0) noexcept
    {
        const uint8_t i_out = outer_.active_cell_ct();
        const uint8_t i_in = inner_.active_cell_ct();

        const uint64_t c_out = outer_.read_ct(i_out);
        const uint64_t c_in = inner_.read_ct(i_in);

        const uint64_t t0 = mix64(c_out ^ m0, (c_in + m1) ^ step_id_);
        const uint64_t t1 = mix64(c_in ^ m2, (c_out + m3) ^ acc_[step_id_ & 3]);

        outer_.write_ct(i_out, std::rotl(c_out + t0, 23) ^ t1);
        inner_.write_ct(i_in, std::rotr(c_in ^ t1, 31) + t0);

        step_common(t0, t1, m0, m1, m2, m3);
    }

    inline void raw_step_sweep(uint64_t m0 = 0, uint64_t m1 = 0, uint64_t m2 = 0,
                               uint64_t m3 = 0) noexcept
    {
        const uint8_t i_out =
            static_cast<uint8_t>((step_id_ * 73ULL + (step_id_ >> 7)) & 127ULL);
        const uint8_t i_in =
            static_cast<uint8_t>((step_id_ * 47ULL + (step_id_ >> 7)) & 127ULL);

        const uint64_t p_out = (static_cast<uint64_t>(outer_.y_phase) << 16) | outer_.lon_phase;
        const uint64_t p_in = (static_cast<uint64_t>(inner_.y_phase) << 16) | inner_.lon_phase;

        const uint64_t c_out = outer_.cells[i_out];
        const uint64_t c_in = inner_.cells[i_in];

        const uint64_t t0 = mix64(c_out ^ m0, (c_in + m1) ^ step_id_ ^ p_out);
        const uint64_t t1 = mix64(c_in ^ m2, (c_out + m3) ^ acc_[step_id_ & 3] ^ p_in);

        outer_.cells[i_out] = std::rotl(c_out + t0, 23) ^ t1;
        inner_.cells[i_in] = std::rotr(c_in ^ t1, 31) + t0;

        step_common(t0, t1, m0, m1, m2, m3);
    }

    inline void raw_step_sweep_ks(uint64_t ks[4], uint64_t m0 = 0, uint64_t m1 = 0,
                                  uint64_t m2 = 0, uint64_t m3 = 0) noexcept
    {
        const uint8_t i_out =
            static_cast<uint8_t>((step_id_ * 73ULL + (step_id_ >> 7)) & 127ULL);
        const uint8_t i_in =
            static_cast<uint8_t>((step_id_ * 47ULL + (step_id_ >> 7)) & 127ULL);

        const uint64_t p_out = (static_cast<uint64_t>(outer_.y_phase) << 16) | outer_.lon_phase;
        const uint64_t p_in = (static_cast<uint64_t>(inner_.y_phase) << 16) | inner_.lon_phase;

        const uint64_t c_out = outer_.cells[i_out];
        const uint64_t c_in = inner_.cells[i_in];

        const uint64_t t0 = mix64(c_out ^ m0, (c_in + m1) ^ step_id_ ^ p_out);
        const uint64_t t1 = mix64(c_in ^ m2, (c_out + m3) ^ acc_[step_id_ & 3] ^ p_in);

        const uint64_t new_out = std::rotl(c_out + t0, 23) ^ t1;
        const uint64_t new_in = std::rotr(c_in ^ t1, 31) + t0;
        outer_.cells[i_out] = new_out;
        inner_.cells[i_in] = new_in;

        step_common(t0, t1, m0, m1, m2, m3);

        ks[0] = mix64(acc_[0] ^ new_out, acc_[1] + new_in);
        ks[1] = mix64(acc_[1] ^ new_in, acc_[2] + new_out);
        ks[2] = mix64(acc_[2] ^ new_out, acc_[3] + new_in);
        ks[3] = mix64(acc_[3] ^ new_in, acc_[0] + new_out);
    }

    void update(std::span<const uint8_t> data) noexcept
    {
        update_impl<StepMode::Fast>(data);
    }

    void update_ct(std::span<const uint8_t> data) noexcept
    {
        update_impl<StepMode::CT>(data);
    }

    void update_sweep(std::span<const uint8_t> data) noexcept
    {
        update_impl<StepMode::Sweep>(data);
    }

    void update(std::string_view text) noexcept
    {
        update(std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(text.data()),
                                        text.size()));
    }

    void flush_barrier_ct(uint64_t domain_tag) noexcept
    {
        std::array<uint8_t, 32> tail {};
        if (buf_len_ > 0)
        {
            std::memcpy(tail.data(), buf_.data(), buf_len_);
        }
        tail[buf_len_] = 0x80;
        uint64_t tw[4];
        std::memcpy(tw, tail.data(), 32);
        raw_step_ct(tw[0], tw[1], tw[2], tw[3]);
        raw_step_ct(domain_tag, total_bytes_, step_id_, buf_len_);
        buf_len_ = 0;
    }

    Digest256 finalize(size_t mix_steps = DEFAULT_MIX_STEPS) noexcept
    {
        return finalize_impl<StepMode::Fast>(mix_steps);
    }

    Digest256 finalize_ct(size_t mix_steps = DEFAULT_MIX_STEPS) noexcept
    {
        return finalize_impl<StepMode::CT>(mix_steps);
    }

    static Digest256 hash(std::span<const uint8_t> data,
                          size_t mix_steps = DEFAULT_MIX_STEPS) noexcept
    {
        Orbital256 h;
        h.update(data);
        return h.finalize(mix_steps);
    }

    static Digest256 hash(std::string_view text, size_t mix_steps = DEFAULT_MIX_STEPS) noexcept
    {
        Orbital256 h;
        h.update(text);
        return h.finalize(mix_steps);
    }

    static Digest256 mac(std::span<const uint8_t> key, std::span<const uint8_t> msg) noexcept
    {
        Orbital256 h;
        h.raw_step_ct(0x4D41435F4F524232ULL, key.size(), 0x1122334455667788ULL,
                      0x99AABBCCDDEEFF00ULL);
        h.update_ct(key);
        h.flush_barrier_ct(0x4B45595F454E4421ULL);
        for (int s = 0; s < 8; ++s)
        {
            h.raw_step_ct();
        }
        h.update_ct(msg);
        return h.finalize_ct();
    }

    static void kdf(std::span<const uint8_t> ikm, std::span<const uint8_t> salt,
                    std::span<const uint8_t> info, std::span<uint8_t> out) noexcept
    {
        const Digest256 prk = mac(salt, ikm);
        std::array<uint8_t, 32> prk_bytes {};
        std::memcpy(prk_bytes.data(), prk.w.data(), 32);

        size_t offset = 0;
        uint64_t counter = 1;
        while (offset < out.size())
        {
            Orbital256 h;
            h.raw_step_ct(0x4B44465F4F524232ULL, counter, info.size(), out.size());
            h.update_ct(prk_bytes);
            h.update_ct(info);
            const Digest256 blk = h.finalize_ct();
            const size_t take = (out.size() - offset < 32) ? (out.size() - offset) : 32;
            std::memcpy(out.data() + offset, blk.w.data(), take);
            offset += take;
            ++counter;
        }
        secure_zero(prk_bytes.data(), prk_bytes.size());
    }

    /* Orbital-MemHard-256 passphrase derivation */
    static void kdf_memhard(std::span<const uint8_t> passphrase, std::span<const uint8_t> salt,
                            uint32_t memory_kib, uint32_t passes, std::span<uint8_t> out)
    {
        if (memory_kib < 8)
        {
            memory_kib = 8;
        }
        if (passes < 1)
        {
            passes = 1;
        }

        const size_t num_blocks = static_cast<size_t>(memory_kib);

        Orbital256 seed_h;
        seed_h.raw_step_ct(0x4D484B44465F5631ULL, memory_kib, passes, out.size());
        seed_h.update_ct(salt);
        seed_h.flush_barrier_ct(0x4D485F53414C5431ULL);
        seed_h.update_ct(passphrase);
        Digest256 h0 = seed_h.finalize_ct(32);

        std::vector<Block1K> blocks(num_blocks);

        fill_init_block(blocks[0], 0, memory_kib, passes, h0);
        fill_init_block(blocks[1], 1, memory_kib, passes, h0);

        // Pass 0: Strictly data-independent indexing
        for (size_t i = 2; i < num_blocks; ++i)
        {
            const size_t j =
                static_cast<size_t>(mix64(static_cast<uint64_t>(i), 0x243f6a8885a308d3ULL) %
                                    static_cast<uint64_t>(i));
            compress_1kib(blocks[i].data(), blocks[i - 1].data(), blocks[j].data(), 0, i,
                          false);
        }

        // Passes 1..P-1: Data-dependent indexing with XOR accumulation
        for (uint32_t p = 1; p < passes; ++p)
        {
            for (size_t i = 0; i < num_blocks; ++i)
            {
                const size_t prev = (i == 0) ? (num_blocks - 1) : (i - 1);
                const size_t j =
                    static_cast<size_t>(mix64(blocks[prev][0], blocks[prev][127] ^ p) %
                                        static_cast<uint64_t>(num_blocks));
                compress_1kib(blocks[i].data(), blocks[prev].data(), blocks[j].data(), p, i,
                              true);
            }
        }

        Orbital256 fin_h;
        fin_h.raw_step_ct(0x4D485F46494E4131ULL, memory_kib, passes, out.size());
        fin_h.raw_step_ct(h0.w[0], h0.w[1], h0.w[2], h0.w[3]);
        absorb_blk(fin_h, blocks[num_blocks - 1]);
        absorb_blk(fin_h, blocks[num_blocks / 2]);
        absorb_blk(fin_h, blocks[0]);
        Digest256 fin = fin_h.finalize_ct(32);

        std::array<uint8_t, 32> fin_bytes {};
        std::memcpy(fin_bytes.data(), fin.w.data(), 32);
        constexpr std::string_view exp_info = "ORBITAL-MEMHARD-EXPAND-V1";
        kdf(fin_bytes, salt,
            std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(exp_info.data()),
                                     exp_info.size()),
            out);

        secure_zero(blocks.data(), blocks.size() * sizeof(Block1K));
        secure_zero(fin_bytes.data(), fin_bytes.size());
        secure_zero(&h0, sizeof(h0));
        secure_zero(&fin, sizeof(fin));
    }

    static Digest256 hash_tree(std::span<const uint8_t> data, size_t chunk_size = (1ULL << 20))
    {
        if (data.size() <= chunk_size)
        {
            Orbital256 h;
            h.raw_step(0x545245455F534E47ULL, data.size(), 0, 0);
            h.update(data);
            return h.finalize();
        }

        const size_t num_chunks = (data.size() + chunk_size - 1) / chunk_size;
        std::vector<Digest256> leaves(num_chunks);

#pragma omp parallel for schedule(static)
        for (int64_t c = 0; c < static_cast<int64_t>(num_chunks); ++c)
        {
            const size_t idx = static_cast<size_t>(c);
            const size_t start = idx * chunk_size;
            const size_t len =
                (start + chunk_size <= data.size()) ? chunk_size : (data.size() - start);
            Orbital256 leaf;
            leaf.raw_step(0x545245455F4C4541ULL, idx, len, num_chunks);
            leaf.update(data.subspan(start, len));
            leaves[idx] = leaf.finalize();
        }

        Orbital256 root;
        root.raw_step(0x545245455F524F4FULL, data.size(), num_chunks, chunk_size);
        for (size_t i = 0; i < leaves.size(); ++i)
        {
            const Digest256 &lf = leaves[i];
            root.raw_step(lf.w[0], lf.w[1], lf.w[2], lf.w[3]);
        }
        return root.finalize();
    }

    std::array<uint64_t, 4> raw_acc() const noexcept
    {
        return acc_;
    }

    static std::string to_hex(const Digest256 &d)
    {
        char out[65];
        std::snprintf(
            out, sizeof(out), "%016llx%016llx%016llx%016llx",
            static_cast<unsigned long long>(d.w[0]), static_cast<unsigned long long>(d.w[1]),
            static_cast<unsigned long long>(d.w[2]), static_cast<unsigned long long>(d.w[3]));
        return std::string(out);
    }

private:
    /* Memory block operations */

    static void fill_init_block(Block1K &blk, uint64_t b_idx, uint32_t memory_kib,
                                uint32_t passes, const Digest256 &h0)
    {
        Orbital256 h;
        h.raw_step_ct(0x4D485F494E495431ULL, b_idx, memory_kib, passes);
        h.raw_step_ct(h0.w[0], h0.w[1], h0.w[2], h0.w[3]);
        for (size_t s = 0; s < 16; ++s)
        {
            h.raw_step_ct();
        }
        for (size_t k = 0; k < 128; k += 4)
        {
            h.raw_step_sweep_ks(&blk[k]);
        }
    }

    static void compress_1kib(uint64_t dst[128], const uint64_t a[128], const uint64_t b[128],
                              uint64_t pass, uint64_t idx, bool xor_into_dst) noexcept
    {
        uint64_t s0 = mix64(pass ^ 0x4D454D4841524431ULL, idx);
        uint64_t s1 = mix64(idx ^ 0x9E3779B97F4A7C15ULL, pass + 1ULL);
        uint64_t s2 = mix64(s0, s1 ^ 0xBF58476D1CE4E5B9ULL);
        uint64_t s3 = mix64(s1, s0 ^ 0x94D049BB133111EBULL);

        uint64_t tmp[128];
        for (size_t i = 0; i < 128; i += 4)
        {
            const uint64_t x0 = a[i] ^ b[i];
            const uint64_t x1 = a[i + 1] ^ b[i + 1];
            const uint64_t x2 = a[i + 2] ^ b[i + 2];
            const uint64_t x3 = a[i + 3] ^ b[i + 3];

            s0 = mix64(s0 ^ x0, s1 + x1);
            s1 = mix64(s1 ^ x1, s2 + x2);
            s2 = mix64(s2 ^ x2, s3 + x3);
            s3 = mix64(s3 ^ x3, s0 + x0);

            tmp[i] = s0;
            tmp[i + 1] = s1;
            tmp[i + 2] = s2;
            tmp[i + 3] = s3;
        }
        for (size_t i = 128; i > 0; i -= 4)
        {
            const size_t k = i - 4;
            s0 = mix64(s0 ^ tmp[k + 3], s3 + tmp[k + 2]);
            s1 = mix64(s1 ^ tmp[k + 2], s0 + tmp[k + 1]);
            s2 = mix64(s2 ^ tmp[k + 1], s1 + tmp[k]);
            s3 = mix64(s3 ^ tmp[k], s2 + tmp[k + 3]);

            if (xor_into_dst)
            {
                dst[k] ^= (tmp[k] ^ s3);
                dst[k + 1] ^= (tmp[k + 1] ^ s2);
                dst[k + 2] ^= (tmp[k + 2] ^ s1);
                dst[k + 3] ^= (tmp[k + 3] ^ s0);
            }
            else
            {
                dst[k] = tmp[k] ^ s3;
                dst[k + 1] = tmp[k + 1] ^ s2;
                dst[k + 2] = tmp[k + 2] ^ s1;
                dst[k + 3] = tmp[k + 3] ^ s0;
            }
        }
        secure_zero(tmp, sizeof(tmp));
    }

    static void absorb_blk(Orbital256 &fin_h, const Block1K &blk)
    {
        fin_h.update_sweep(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t *>(blk.data()), sizeof(Block1K)));
    }

    inline void step_common(uint64_t t0, uint64_t t1, uint64_t m0, uint64_t m1, uint64_t m2,
                            uint64_t m3) noexcept
    {
        const uint64_t a0 = acc_[0], a1 = acc_[1], a2 = acc_[2], a3 = acc_[3];
        acc_[0] = mix64(a0 ^ t0, a1 + m0);
        acc_[1] = mix64(a1 ^ t1, a2 + m1);
        acc_[2] = mix64(a2 ^ t1, a3 + m2);
        acc_[3] = mix64(a3 ^ t0, a0 + m3);

        outer_.y_phase += static_cast<uint16_t>((t1 & 0xFFFFU) | 1U);
        outer_.lon_phase += static_cast<uint16_t>(((t1 >> 16) & 0xFFFFU) | 1U);
        inner_.y_phase -= static_cast<uint16_t>((t0 & 0xFFFFU) | 1U);
        inner_.lon_phase -= static_cast<uint16_t>(((t0 >> 16) & 0xFFFFU) | 1U);

        ++step_id_;
    }

    template <StepMode M>
    inline void dispatch_step(uint64_t m0 = 0, uint64_t m1 = 0, uint64_t m2 = 0,
                              uint64_t m3 = 0) noexcept
    {
        if constexpr (M == StepMode::Fast)
        {
            raw_step(m0, m1, m2, m3);
        }
        else if constexpr (M == StepMode::CT)
        {
            raw_step_ct(m0, m1, m2, m3);
        }
        else
        {
            raw_step_sweep(m0, m1, m2, m3);
        }
    }

    template <StepMode M>
    void update_impl(std::span<const uint8_t> data) noexcept
    {
        total_bytes_ += data.size();
        size_t i = 0;

        if (buf_len_ > 0)
        {
            const size_t need = 32 - buf_len_;
            const size_t take = (data.size() < need) ? data.size() : need;
            std::memcpy(buf_.data() + buf_len_, data.data(), take);
            buf_len_ += take;
            i += take;
            if (buf_len_ == 32)
            {
                uint64_t w[4];
                std::memcpy(w, buf_.data(), 32);
                dispatch_step<M>(w[0], w[1], w[2], w[3]);
                buf_len_ = 0;
            }
        }

        while (i + 32 <= data.size())
        {
            uint64_t w[4];
            std::memcpy(w, data.data() + i, 32);
            dispatch_step<M>(w[0], w[1], w[2], w[3]);
            i += 32;
        }

        if (i < data.size())
        {
            const size_t rem = data.size() - i;
            std::memcpy(buf_.data(), data.data() + i, rem);
            buf_len_ = rem;
        }
    }

    template <StepMode M>
    Digest256 finalize_impl(size_t mix_steps) noexcept
    {
        std::array<uint8_t, 32> tail {};
        if (buf_len_ > 0)
        {
            std::memcpy(tail.data(), buf_.data(), buf_len_);
        }
        tail[buf_len_] = 0x80;
        uint64_t tw[4];
        std::memcpy(tw, tail.data(), 32);
        dispatch_step<M>(tw[0], tw[1], tw[2], tw[3]);
        dispatch_step<M>(total_bytes_, 0xFF00FF00FF00FF00ULL,
                         total_bytes_ ^ 0xA5A5A5A5A5A5A5A5ULL, step_id_);
        for (size_t s = 0; s < mix_steps; ++s)
        {
            dispatch_step<M>();
        }

        Digest256 out {};
        for (size_t k = 0; k < 4; ++k)
        {
            dispatch_step<M>();
            out.w[k] = acc_[k];
        }
        return out;
    }

    Sphere outer_ {};
    Sphere inner_ {};
    std::array<uint64_t, 4> acc_ {};
    uint64_t step_id_ {};
    std::array<uint8_t, 32> buf_ {};
    size_t buf_len_ {};
    uint64_t total_bytes_ {};
};

/* Orbital-SIV-256 authenticated encryption */
struct SIVKeys
{
    std::array<uint8_t, 32> k_auth {};
    std::array<uint8_t, 32> k_enc {};

    SIVKeys() = default;

    ~SIVKeys()
    {
        secure_zero(k_auth.data(), k_auth.size());
        secure_zero(k_enc.data(), k_enc.size());
    }

    SIVKeys(const SIVKeys &) = default;
    SIVKeys &operator=(const SIVKeys &) = default;
};

class OrbitalSIV256
{
    static std::span<const uint8_t> byte_span(std::string_view sv)
    {
        return std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(sv.data()),
                                        sv.size());
    }

    static void process_chunk(const uint64_t kw[4], const Digest256 &tag,
                              std::span<const uint8_t> in, std::span<uint8_t> out, size_t idx,
                              size_t start, size_t len, size_t num_chunks)
    {
        Orbital256 h;
        h.raw_step_ct(0x5349565F454E4331ULL, idx, len, num_chunks);
        h.raw_step_ct(kw[0], kw[1], kw[2], kw[3]);
        h.raw_step_ct(tag.w[0], tag.w[1], tag.w[2], tag.w[3]);
        for (size_t s = 0; s < CT_INIT_STEPS; ++s)
        {
            h.raw_step_ct();
        }

        const uint8_t *src = in.data() + start;
        uint8_t *dst = out.data() + start;
        size_t i = 0;
        uint64_t ks[4];
        uint64_t blk[4];
        while (i + 32 <= len)
        {
            h.raw_step_sweep_ks(ks);
            std::memcpy(blk, src + i, 32);
            blk[0] ^= ks[0];
            blk[1] ^= ks[1];
            blk[2] ^= ks[2];
            blk[3] ^= ks[3];
            std::memcpy(dst + i, blk, 32);
            i += 32;
        }
        if (i < len)
        {
            h.raw_step_sweep_ks(ks);
            uint8_t ks_bytes[32];
            std::memcpy(ks_bytes, ks, 32);
            for (size_t b = 0; i + b < len; ++b)
            {
                dst[i + b] = static_cast<uint8_t>(src[i + b] ^ ks_bytes[b]);
            }
        }
    }

public:
    static constexpr size_t DEFAULT_CHUNK_SIZE = (1ULL << 20);  // 1 MB parallel worker chunks
    static constexpr uint32_t DEFAULT_FRAME_SIZE = (32U << 20); // 32 MB file framing
    static constexpr size_t CT_INIT_STEPS = 16;

    static SIVKeys derive_keys(std::span<const uint8_t> master_key,
                               std::span<const uint8_t> salt) noexcept
    {
        SIVKeys keys;
        constexpr std::string_view info_auth = "ORB-SIV-AUTH-KEY";
        constexpr std::string_view info_enc = "ORB-SIV-ENC-KEY";
        Orbital256::kdf(master_key, salt, byte_span(info_auth), keys.k_auth);
        Orbital256::kdf(master_key, salt, byte_span(info_enc), keys.k_enc);
        return keys;
    }

    static SIVKeys derive_keys(std::span<const uint8_t> master_key) noexcept
    {
        constexpr std::string_view def_salt = "ORBITAL-SIV-256-V1";
        return derive_keys(master_key, std::span<const uint8_t>(
                                           reinterpret_cast<const uint8_t *>(def_salt.data()),
                                           def_salt.size()));
    }

    static Digest256 compute_tag(const SIVKeys &keys, std::span<const uint8_t> nonce,
                                 std::span<const uint8_t> ad, std::span<const uint8_t> pt,
                                 size_t chunk_size = DEFAULT_CHUNK_SIZE)
    {
        uint64_t kw[4];
        std::memcpy(kw, keys.k_auth.data(), 32);

        if (pt.size() <= chunk_size)
        {
            Orbital256 h;
            h.raw_step_ct(0x5349565F534E4731ULL, nonce.size(), ad.size(), pt.size());
            h.raw_step_ct(kw[0], kw[1], kw[2], kw[3]);
            h.update_ct(nonce);
            h.flush_barrier_ct(0x5349565F4E4F4E31ULL);
            for (size_t s = 0; s < CT_INIT_STEPS; ++s)
            {
                h.raw_step_ct();
            }
            h.update_sweep(ad);
            h.flush_barrier_ct(0x5349565F41444231ULL);
            h.update_sweep(pt);
            return h.finalize_ct(32);
        }

        Orbital256 ad_h;
        ad_h.raw_step_ct(0x5349565F41443031ULL, nonce.size(), ad.size(), pt.size());
        ad_h.raw_step_ct(kw[0], kw[1], kw[2], kw[3]);
        ad_h.update_ct(nonce);
        ad_h.flush_barrier_ct(0x5349565F41444E31ULL);
        for (size_t s = 0; s < CT_INIT_STEPS; ++s)
        {
            ad_h.raw_step_ct();
        }
        ad_h.update_sweep(ad);
        const Digest256 ad_digest = ad_h.finalize_ct(16);

        const size_t num_chunks = (pt.size() + chunk_size - 1) / chunk_size;
        std::vector<Digest256> leaves(num_chunks);

#pragma omp parallel for schedule(static)
        for (int64_t c = 0; c < static_cast<int64_t>(num_chunks); ++c)
        {
            const size_t idx = static_cast<size_t>(c);
            const size_t start = idx * chunk_size;
            const size_t len =
                (start + chunk_size <= pt.size()) ? chunk_size : (pt.size() - start);
            Orbital256 leaf;
            leaf.raw_step_ct(0x5349565F4C454131ULL, idx, len, num_chunks);
            leaf.raw_step_ct(kw[0], kw[1], kw[2], kw[3]);
            leaf.update_ct(nonce);
            leaf.flush_barrier_ct(0x5349565F4C4E4331ULL);
            for (size_t s = 0; s < CT_INIT_STEPS; ++s)
            {
                leaf.raw_step_ct();
            }
            leaf.update_sweep(pt.subspan(start, len));
            leaves[idx] = leaf.finalize_ct(16);
        }

        Orbital256 root;
        root.raw_step_ct(0x5349565F524F4F31ULL, pt.size(), num_chunks, chunk_size);
        root.raw_step_ct(kw[0], kw[1], kw[2], kw[3]);
        root.raw_step_ct(ad_digest.w[0], ad_digest.w[1], ad_digest.w[2], ad_digest.w[3]);
        for (size_t i = 0; i < leaves.size(); ++i)
        {
            const Digest256 &lf = leaves[i];
            root.raw_step_ct(lf.w[0], lf.w[1], lf.w[2], lf.w[3]);
        }
        return root.finalize_ct(32);
    }

    static void xor_keystream(const SIVKeys &keys, const Digest256 &tag,
                              std::span<const uint8_t> in, std::span<uint8_t> out,
                              size_t chunk_size = DEFAULT_CHUNK_SIZE)
    {
        if (in.empty())
        {
            return;
        }
        uint64_t kw[4];
        std::memcpy(kw, keys.k_enc.data(), 32);

        if (in.size() <= chunk_size)
        {
            process_chunk(kw, tag, in, out, 0, 0, in.size(), 1);
            return;
        }

        const size_t num_chunks = (in.size() + chunk_size - 1) / chunk_size;
#pragma omp parallel for schedule(static)
        for (int64_t c = 0; c < static_cast<int64_t>(num_chunks); ++c)
        {
            const size_t idx = static_cast<size_t>(c);
            const size_t start = idx * chunk_size;
            const size_t len =
                (start + chunk_size <= in.size()) ? chunk_size : (in.size() - start);
            process_chunk(kw, tag, in, out, idx, start, len, num_chunks);
        }
    }

    static Digest256 encrypt(const SIVKeys &keys, std::span<const uint8_t> nonce,
                             std::span<const uint8_t> ad, std::span<const uint8_t> plaintext,
                             std::span<uint8_t> ciphertext_out,
                             size_t chunk_size = DEFAULT_CHUNK_SIZE)
    {
        const Digest256 tag = compute_tag(keys, nonce, ad, plaintext, chunk_size);
        xor_keystream(keys, tag, plaintext, ciphertext_out, chunk_size);
        return tag;
    }

    static bool decrypt(const SIVKeys &keys, std::span<const uint8_t> nonce,
                        std::span<const uint8_t> ad, std::span<const uint8_t> ciphertext,
                        const Digest256 &tag, std::span<uint8_t> plaintext_out,
                        size_t chunk_size = DEFAULT_CHUNK_SIZE)
    {
        if (plaintext_out.size() != ciphertext.size())
        {
            return false;
        }
        xor_keystream(keys, tag, ciphertext, plaintext_out, chunk_size);
        const Digest256 expected = compute_tag(keys, nonce, ad, plaintext_out, chunk_size);
        uint64_t ok_mask = ct_equal_mask(tag, expected);

        uint8_t *dst = plaintext_out.data();
        const size_t n = plaintext_out.size();
        if (n <= chunk_size)
        {
            uint8_t keep = static_cast<uint8_t>(ok_mask & 0xFFU);
            ct_barrier(keep);
            for (size_t i = 0; i < n; ++i)
            {
                dst[i] &= keep;
            }
            ct_mem_barrier(dst);
        }
        else if (ok_mask == 0ULL)
        {
#pragma omp parallel for schedule(static)
            for (int64_t i = 0; i < static_cast<int64_t>(n); ++i)
            {
                static_cast<volatile uint8_t *>(dst)[static_cast<size_t>(i)] = 0;
            }
        }
        return ok_mask != 0ULL;
    }
};

} // namespace orbital2

#endif /* MORFMOD_ORBITAL256_HPP_INCLUDED */
