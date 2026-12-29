/***********************************************************************
 *  Orbital-256 by MORFMOD
 *  Copyright (c) 2026 MORFMOD.  MIT License.
 *
 *  reference.hpp  -  Reference arithmetic and hash state.
 **********************************************************************/

#ifndef MORFMOD_REFERENCE_HPP_INCLUDED
#define MORFMOD_REFERENCE_HPP_INCLUDED

#include "require23.hpp"
#include <array>
#include <cstdint>
#include <span>
#include <vector>

// A separate mathematical transcription of the default sequential hash.
// Deliberately avoids the production lookup table, rotations and wide multiplier.
namespace reference
{
typedef std::uint64_t U;
typedef std::array<U, 4> Block;

struct Wide
{
    U lo, hi;
};

constexpr Wide multiply(U x, U y)
{
    constexpr U mask = 0xffffffffULL;
    const U p = (x & mask) * (y & mask);
    const U q = (x >> 32) * (y & mask);
    const U r = (x & mask) * (y >> 32);
    const U s = (x >> 32) * (y >> 32);
    const U carry = (p >> 32) + (q & mask) + (r & mask);
    return { (p & mask) | (carry << 32), s + (q >> 32) + (r >> 32) + (carry >> 32) };
}

static_assert(multiply(~U {}, ~U {}).lo == 1 && multiply(~U {}, ~U {}).hi == ~U { 1 });

constexpr U mix(U a, U b)
{
    const U x = a ^ 0x9e3779b97f4a7c15ULL, y = b ^ 0xbf58476d1ce4e5b9ULL;
    const Wide product = multiply(x, y);
    const U lo = product.lo, hi = product.hi;
    return (lo ^ ((hi << 29) | (hi >> 35))) + (x ^ ((y >> 17) | (y << 47)));
}

struct Globe
{
    std::array<U, 128> cells {};
    std::uint16_t y {}, lon {};

    unsigned index() const
    {
        constexpr unsigned widths[] { 4, 10, 14, 17, 19, 19, 17, 14, 10, 4 };
        const unsigned bin = y / 512u;
        unsigned row = 0, first = 0;
        while (bin >= first + widths[row])
        {
            first += widths[row++];
        }
        const unsigned w = widths[row];
        return first + ((lon * w + (row % 2) * 32768u) / 65536u) % w;
    }
};

struct Model
{
    static std::uint16_t odd(U x)
    {
        return static_cast<std::uint16_t>(x | 1);
    }

    Globe outer { {}, 0x1337, 0x2A10 }, inner { {}, 0xBEEF, 0x4120 };
    Block a { 0x243f6a8885a308d3ULL, 0x13198a2e03707344ULL, 0xa4093822299f31d0ULL,
              0x082efa98ec4e6c89ULL };
    U depth {};

    Model()
    {
        for (U i = 0; i < 128; ++i)
        {
            outer.cells[i] = mix(65537 + i, i * i ^ 0x517cc1b727220a95ULL);
            inner.cells[i] = mix(131074 + i, i * i ^ 0x2545f4914f6cdd1dULL);
        }
    }

    std::array<U, 2> advance(const Block &b)
    {
        U &left = outer.cells[outer.index()];
        U &right = inner.cells[inner.index()];
        const U t = mix(left ^ b[0], (right + b[1]) ^ depth);
        const U u = mix(right ^ b[2], (left + b[3]) ^ a[depth % 4]);
        const U l = left + t, r = right ^ u;
        left = ((l << 23) | (l >> 41)) ^ u;
        right = ((r >> 31) | (r << 33)) + t;
        const Block old = a;
        for (unsigned i = 0; i < 4; ++i)
        {
            a[i] = mix(old[i] ^ ((i == 1 || i == 2) ? u : t), old[(i + 1) % 4] + b[i]);
        }

        outer.y += odd(u);
        outer.lon += odd(u / 65536);
        inner.y -= odd(t);
        inner.lon -= odd(t / 65536);
        ++depth;
        return { t, u };
    }
};

inline std::vector<Block> frames(std::span<const std::uint8_t> bytes)
{
    const U n = bytes.size();
    std::vector<Block> blocks(n / 32 + 1, Block {});
    for (std::size_t i = 0; i <= n; ++i)
    {
        const U value = i == n ? 128 : bytes[i];
        blocks[i / 32][(i / 8) % 4] |= value << (8 * (i % 8));
    }
    blocks.push_back({ n, 0xff00ff00ff00ff00ULL, n ^ 0xa5a5a5a5a5a5a5a5ULL, n / 32 + 1 });
    blocks.insert(blocks.end(), 36, Block {});
    return blocks;
}

inline Block digest(std::span<const Block> input)
{
    Model model;
    Block out {};
    for (Block b : input)
    {
        model.advance(b);
        const std::size_t remaining = input.size() - model.depth;
        if (remaining < 4)
        {
            out[3 - remaining] = model.a[3 - remaining];
        }
    }
    return out;
}
} // namespace reference

#endif /* MORFMOD_REFERENCE_HPP_INCLUDED */
