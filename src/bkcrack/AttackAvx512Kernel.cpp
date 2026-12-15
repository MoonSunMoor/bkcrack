#include "AttackAvx512.hpp"

#include <bkcrack/MultTab.hpp>

#include <bit>
#include <immintrin.h>

namespace
{
constexpr auto mult             = MultTab::mult;
constexpr auto multInv          = MultTab::multInv;
constexpr auto multInvSquared   = multInv * multInv;
constexpr auto fiberWidth       = maxdiff<24>;
constexpr auto yRange           = 1u << 24;
constexpr auto forwardCellWidth = 1u << 27;
constexpr auto forwardGridStep  = 32 * mult;

// 384 roots per chunk keeps the active ping-pong buffers around 10.7 KiB (fitting 32 KiB L1D
// even under 2-way SMT) while sliceLimit bounds total stack allocation below 25 KiB.
constexpr auto chunkRoots  = std::uint32_t{384};
constexpr auto sliceLimit  = std::size_t{512};
constexpr auto bufCapacity = 2 * sliceLimit + 16; // odd cache-line stride avoids 4 KiB L1D set aliasing

// The two possible residues cover every forward byte candidate.
static_assert(32ull * mult == (1ull << 32) + forwardGridStep);
static_assert(255ull * (mult - forwardCellWidth) + yRange - 1 < 2ull * forwardCellWidth);
static_assert(forwardCellWidth - 31 * (mult - forwardCellWidth) > 6 * forwardGridStep);
static_assert(forwardCellWidth < 8 * forwardGridStep);

// For offset < 2^27, forwardGridStep slightly exceeds 2^24 so offset >> 24 is quotient or quotient + 1,
// and the signed residual bit uniquely identifies the +1 overestimate.
static_assert(forwardGridStep > yRange && 6ull * forwardGridStep <= 7ull * yRange);
static_assert(forwardGridStep < (1u << 31));
static_assert(2 * chunkRoots + 16 <= bufCapacity);
static_assert(bufCapacity % 16 == 0 && (bufCapacity / 16) % 2 == 1);

// The two neighboring residues contain every byte satisfying d - multInv * u <=
// fiberWidth.
static_assert(311ull * multInv == 264ull * (1ull << 32) - 3796725);
static_assert((264 * 86) % 311 == 1);
static_assert(2 * 311ull * fiberWidth < 3ull * (1ull << 32));
static_assert(2 * 3796725ull * 255 < (1ull << 32));
static_assert(310u * (311u * 18123u - 86u * 65536u) < 65536u);

#ifdef _MSC_VER
#define BKCRACK_AVX512_NOINLINE __declspec(noinline)
#else
#define BKCRACK_AVX512_NOINLINE __attribute__((noinline))
#endif

auto broadcast(std::uint32_t value) -> __m512i
{
    return _mm512_set1_epi32(static_cast<int>(value));
}

struct RootFiber
{
    __m512i   first, second;
    __mmask16 keepFirst, keepSecond;
};

auto getRootFiber(__m512i difference) -> RootFiber
{
    const auto even = _mm512_mul_epu32(difference, broadcast(311));
    const auto odd  = _mm512_mul_epu32(_mm512_srli_epi64(difference, 32), broadcast(311));
    const auto t    = _mm512_mask_blend_epi32(0xaaaa, _mm512_srli_epi64(even, 32), odd);
    const auto low  = _mm512_mullo_epi32(difference, broadcast(311));

    // t <= 310; the 16-bit reciprocal gives (86 * t) % 311 exactly.
    const auto quotient = _mm512_mulhi_epu16(t, _mm512_set1_epi16(18123));
    const auto first    = _mm512_sub_epi16(_mm512_mullo_epi16(t, _mm512_set1_epi16(86)),
                                           _mm512_mullo_epi16(quotient, _mm512_set1_epi16(311)));
    const auto negative = _mm512_cmplt_epu32_mask(low, broadcast(0x80000000u));
    const auto raw      = _mm512_add_epi32(first, _mm512_mask_blend_epi32(negative, broadcast(86), broadcast(225)));
    const auto wrap     = _mm512_cmpge_epu32_mask(raw, broadcast(311));
    const auto second   = _mm512_sub_epi32(raw, _mm512_maskz_mov_epi32(wrap, broadcast(311)));

    const auto residualFirst = _mm512_sub_epi32(difference, _mm512_mullo_epi32(first, broadcast(multInv)));
    const auto correction =
        _mm512_sub_epi32(_mm512_mask_blend_epi32(negative, broadcast(multInv * 86), broadcast(multInv * 225)),
                         _mm512_maskz_mov_epi32(wrap, broadcast(multInv * 311)));
    const auto      residualSecond = _mm512_sub_epi32(residualFirst, correction);
    const __mmask16 keepFirst      = _mm512_mask_cmple_epu32_mask(_mm512_cmplt_epu32_mask(first, broadcast(256)),
                                                                  residualFirst, broadcast(fiberWidth));
    const __mmask16 keepSecond     = _mm512_mask_cmple_epu32_mask(_mm512_cmplt_epu32_mask(second, broadcast(256)),
                                                                  residualSecond, broadcast(fiberWidth));
    return {first, second, keepFirst, keepSecond};
}

struct ForwardFiber
{
    __m512i   first, second;
    __m512i   residualFirst, residualSecond;
    __mmask16 keepFirst, keepSecond;
};

// Bytes u satisfying uint32(difference - mult*u) < yRange.
// Since 32*mult = 2^32 + forwardGridStep, u mod 32 is cell or (cell-1) mod 32.
auto getForwardFiber(__m512i difference, __mmask16 eligible) -> ForwardFiber
{
    const auto cell   = _mm512_srli_epi32(difference, 27);
    const auto offset = _mm512_sub_epi32(difference, _mm512_mullo_epi32(cell, broadcast(mult)));

    // Exact branchless division by forwardGridStep for all offset < 2^27.
    const auto qEst          = _mm512_srli_epi32(offset, 24);
    const auto rEst          = _mm512_sub_epi32(offset, _mm512_mullo_epi32(qEst, broadcast(forwardGridStep)));
    const auto neg           = _mm512_srai_epi32(rEst, 31);
    const auto quotient      = _mm512_add_epi32(qEst, neg);
    const auto residualFirst = _mm512_add_epi32(rEst, _mm512_and_si512(neg, broadcast(forwardGridStep)));
    const auto first         = _mm512_add_epi32(cell, _mm512_slli_epi32(quotient, 5));

    // The second residue can only yield a byte with quotient 6 or 7.
    const auto secondOffset = _mm512_sub_epi32(
        _mm512_add_epi32(offset, broadcast(mult)),
        _mm512_maskz_mov_epi32(_mm512_cmpeq_epi32_mask(cell, _mm512_setzero_si512()), broadcast(forwardGridStep)));
    const auto quotient7 = _mm512_cmpge_epu32_mask(secondOffset, broadcast(7 * forwardGridStep));
    const auto second    = _mm512_add_epi32(_mm512_and_si512(_mm512_sub_epi32(cell, broadcast(1)), broadcast(31)),
                                            _mm512_mask_blend_epi32(quotient7, broadcast(6 * 32), broadcast(7 * 32)));
    const auto residualSecond =
        _mm512_sub_epi32(secondOffset, _mm512_mask_blend_epi32(quotient7, broadcast(6 * forwardGridStep),
                                                               broadcast(7 * forwardGridStep)));
    const __mmask16 keepFirst = _mm512_mask_cmplt_epu32_mask(
        _mm512_mask_cmplt_epu32_mask(eligible, offset, broadcast(forwardCellWidth)), residualFirst, broadcast(yRange));
    const auto keepSecond = _mm512_mask_cmplt_epu32_mask(eligible, residualSecond, broadcast(yRange));
    return {first, second, residualFirst, residualSecond, keepFirst, keepSecond};
}

// Generate the four low-X3 linear maps from CRC's bitwise definition at compile time.
constexpr auto crc32(std::uint32_t x) -> std::uint32_t
{
    for (auto i = 0; i < 8; ++i)
        x = (x >> 1) ^ ((x & 1) ? 0xedb88320u : 0u);
    return x;
}

constexpr auto crc32inv(std::uint32_t x) -> std::uint32_t
{
    for (auto i = 0; i < 8; ++i)
    {
        const auto high = x >> 31;
        x               = ((x ^ (high ? 0xedb88320u : 0u)) << 1) | high;
    }
    return x;
}

constexpr auto projectX3LowBytes(std::array<std::uint8_t, 4> low) -> std::uint8_t
{
    auto x = std::uint32_t{low[0]};
    for (auto i = 1; i < 4; ++i)
        x = (crc32(x) & mask<8, 32>) | low[i];
    for (auto i = 0; i < 4; ++i)
        x = crc32inv(x);
    return lsb(x);
}

constexpr auto x3Matrices = []
{
    auto matrices = std::array<std::uint64_t, 4>{};
    for (auto byte = 0; byte < 4; ++byte)
        for (auto bit = 0; bit < 8; ++bit)
        {
            auto low       = std::array<std::uint8_t, 4>{};
            low[byte]      = 1u << bit;
            const auto out = projectX3LowBytes(low);
            for (auto row = 0; row < 8; ++row)
                matrices[byte] |= std::uint64_t{(out >> row) & 1u} << ((7 - row) * 8 + bit);
        }
    return matrices;
}();

auto projectX3(__m512i packed, std::uint8_t bias) -> __m512i
{
    auto low = _mm512_gf2p8affine_epi64_epi8(packed, _mm512_set1_epi64(x3Matrices[0]), 0);
    low      = _mm512_xor_si512(
        low, _mm512_gf2p8affine_epi64_epi8(_mm512_srli_epi32(packed, 8), _mm512_set1_epi64(x3Matrices[1]), 0));
    low = _mm512_xor_si512(
        low, _mm512_gf2p8affine_epi64_epi8(_mm512_srli_epi32(packed, 16), _mm512_set1_epi64(x3Matrices[2]), 0));
    low = _mm512_xor_si512(
        low, _mm512_gf2p8affine_epi64_epi8(_mm512_srli_epi32(packed, 24), _mm512_set1_epi64(x3Matrices[3]), 0));
    return _mm512_and_si512(_mm512_xor_si512(low, broadcast(bias)), broadcast(255));
}

auto laneMask(std::size_t remaining) -> __mmask16
{
    return remaining >= 16 ? __mmask16{0xffff} : static_cast<__mmask16>((1u << remaining) - 1);
}

// SoA ping-pong buffer holding active candidates for one BFS depth.
// At depth 0 (roots), only y3[0..count) is populated.
struct CandidateBuffer
{
    alignas(64) std::uint32_t y3[bufCapacity];
    alignas(64) std::uint32_t y[bufCapacity];
    alignas(64) std::uint32_t packed[bufCapacity];
    std::size_t count = 0;

    void pushRoots(__mmask16 mask, __m512i roots)
    {
        if (!mask)
            return;
        _mm512_storeu_si512(y3 + count, _mm512_maskz_compress_epi32(mask, roots));
        count += std::popcount(mask);
    }

    void push(__mmask16 mask, __m512i vY3, __m512i vY, __m512i vPacked)
    {
        if (!mask)
            return;
        _mm512_storeu_si512(y3 + count, _mm512_maskz_compress_epi32(mask, vY3));
        _mm512_storeu_si512(y + count, _mm512_maskz_compress_epi32(mask, vY));
        _mm512_storeu_si512(packed + count, _mm512_maskz_compress_epi32(mask, vPacked));
        count += std::popcount(mask);
    }
};

// Cold scalar fallback used only when a depth exceeds sliceLimit candidates,
// keeping the stack footprint bounded under arbitrary adversarial branching.
template <class Verify>
void exploreExcessNode(int depth, std::uint32_t y3, std::uint32_t y, std::uint32_t packed,
                       const Avx512YContext& context, Verify& verify)
{
    if (depth == 4)
    {
        const auto low = std::array<std::uint8_t, 4>{
            static_cast<std::uint8_t>(packed),
            static_cast<std::uint8_t>(packed >> 8),
            static_cast<std::uint8_t>(packed >> 16),
            static_cast<std::uint8_t>(packed >> 24),
        };
        const auto x3    = static_cast<std::uint8_t>(projectX3LowBytes(low) ^ context.x3PlaintextBias);
        const auto bound = y3 * multInvSquared - x3 * multInv - (multInvSquared + multInv + context.y1Constraint);
        if (bound <= maxdiff<26>)
            verify(Avx512Candidate{y3, y, packed});
        return;
    }

    const auto nextDepth = depth + 1;
    const auto shift     = 8 * (nextDepth - 1);
    const auto upper     = context.yHigh[nextDepth + 1] + (yRange - 1);
    const auto fiber     = MultTab::getForwardFiber(upper - (mult * y + 1));
    if (fiber.keepFirst)
        exploreExcessNode(nextDepth, y3, upper - fiber.residualFirst, packed | (fiber.first << shift), context, verify);
    if (fiber.keepSecond)
        exploreExcessNode(nextDepth, y3, upper - fiber.residualSecond, packed | (fiber.second << shift), context,
                          verify);
}

template <int Depth, class Verify>
BKCRACK_AVX512_NOINLINE void drainExcess(const CandidateBuffer& buf, const Avx512YContext& context, Verify verify)
{
    for (auto i = sliceLimit; i < buf.count; ++i)
    {
        if constexpr (Depth == 0)
            exploreExcessNode(0, buf.y3[i], buf.y3[i], 0, context, verify);
        else
            exploreExcessNode(Depth, buf.y3[i], buf.y[i], buf.packed[i], context, verify);
    }
}

template <int Depth, class Verify>
void clampToSlice(CandidateBuffer& buf, const Avx512YContext& context, Verify verify)
{
    if (buf.count > sliceLimit) [[unlikely]]
    {
        drainExcess<Depth>(buf, context, verify);
        buf.count = sliceLimit;
    }
}

void generateRoots(CandidateBuffer& out, __m512i& base, __m512i& diff, std::uint32_t chunkLen)
{
    const auto baseStep = broadcast(16u << 8);
    const auto diffStep = broadcast(16u * 256u * multInv);

    out.count = 0;
    for (std::uint32_t k = 0; k < chunkLen; k += 16)
    {
        const auto fiber = getRootFiber(diff);
        out.pushRoots(fiber.keepFirst, _mm512_or_si512(base, fiber.first));
        out.pushRoots(fiber.keepSecond, _mm512_or_si512(base, fiber.second));
        base = _mm512_add_epi32(base, baseStep);
        diff = _mm512_sub_epi32(diff, diffStep);
    }
}

// Expand depth (Depth - 1) candidates in `in` into depth `Depth` candidates in `out`.
template <int Depth>
void runForwardStage(const CandidateBuffer& in, CandidateBuffer& out, __m512i upper)
{
    static_assert(Depth >= 1 && Depth <= 4);
    constexpr auto shift = 8 * (Depth - 1);

    out.count = 0;
    for (std::size_t i = 0; i < in.count; i += 16)
    {
        const auto active = laneMask(in.count - i);
        const auto vY3    = _mm512_loadu_si512(in.y3 + i);
        const auto vY     = [&]
        {
            if constexpr (Depth == 1)
                return vY3;
            else
                return _mm512_loadu_si512(in.y + i);
        }();
        const auto base  = _mm512_add_epi32(_mm512_mullo_epi32(vY, broadcast(mult)), broadcast(1));
        const auto fiber = getForwardFiber(_mm512_sub_epi32(upper, base), active);

        const auto primaryMask = static_cast<__mmask16>(fiber.keepFirst | fiber.keepSecond);
        const auto primaryByte = _mm512_mask_blend_epi32(fiber.keepFirst, fiber.second, fiber.first);
        const auto primaryResidual =
            _mm512_mask_blend_epi32(fiber.keepFirst, fiber.residualSecond, fiber.residualFirst);
        const auto primaryY = _mm512_sub_epi32(upper, primaryResidual);

        const auto secondaryMask = static_cast<__mmask16>(fiber.keepFirst & fiber.keepSecond);
        const auto secondaryY    = _mm512_sub_epi32(upper, fiber.residualSecond);

        if constexpr (Depth == 1)
        {
            out.push(primaryMask, vY3, primaryY, primaryByte);
            out.push(secondaryMask, vY3, secondaryY, fiber.second);
        }
        else
        {
            const auto vPacked = _mm512_loadu_si512(in.packed + i);
            out.push(primaryMask, vY3, primaryY, _mm512_or_si512(vPacked, _mm512_slli_epi32(primaryByte, shift)));
            out.push(secondaryMask, vY3, secondaryY, _mm512_or_si512(vPacked, _mm512_slli_epi32(fiber.second, shift)));
        }
    }
}

template <class Verify>
void evaluateLeaves(const CandidateBuffer& leaves, const Avx512YContext& context, __m512i y1Bias, Verify verify)
{
    for (std::size_t i = 0; i < leaves.count; i += 16)
    {
        const auto active    = laneMask(leaves.count - i);
        const auto vY3       = _mm512_loadu_si512(leaves.y3 + i);
        const auto vY7       = _mm512_loadu_si512(leaves.y + i);
        const auto vPacked   = _mm512_loadu_si512(leaves.packed + i);
        const auto x3        = projectX3(vPacked, context.x3PlaintextBias);
        const auto bound     = _mm512_sub_epi32(_mm512_sub_epi32(_mm512_mullo_epi32(vY3, broadcast(multInvSquared)),
                                                                 _mm512_mullo_epi32(x3, broadcast(multInv))),
                                                y1Bias);
        auto       survivors = static_cast<__mmask16>(active & _mm512_cmple_epu32_mask(bound, broadcast(maxdiff<26>)));
        if (survivors)
        {
            alignas(64) auto y3Arr     = std::array<std::uint32_t, 16>{};
            alignas(64) auto y7Arr     = std::array<std::uint32_t, 16>{};
            alignas(64) auto packedArr = std::array<std::uint32_t, 16>{};
            _mm512_store_si512(y3Arr.data(), vY3);
            _mm512_store_si512(y7Arr.data(), vY7);
            _mm512_store_si512(packedArr.data(), vPacked);
            do
            {
                const auto lane = std::countr_zero(survivors);
                verify(Avx512Candidate{y3Arr[lane], y7Arr[lane], packedArr[lane]});
                survivors &= survivors - 1;
            } while (survivors);
        }
    }
}
} // namespace

// Preserve the runtime dispatch boundary when MSVC link-time optimization is enabled.
#ifdef _MSC_VER
__declspec(noinline)
#endif
void AttackAvx512::exploreYlists(const Avx512YContext& context)
{
    CandidateBuffer bufA;
    CandidateBuffer bufB;

    const auto verify = [this](const Avx512Candidate& candidate) { verifyXlist(candidate); };
    const auto upper4 = broadcast(context.yHigh[2] + (yRange - 1));
    const auto upper5 = broadcast(context.yHigh[3] + (yRange - 1));
    const auto upper6 = broadcast(context.yHigh[4] + (yRange - 1));
    const auto upper7 = broadcast(context.yHigh[5] + (yRange - 1));
    const auto y1Bias = broadcast(multInvSquared + multInv + context.y1Constraint);

    const auto lanes = _mm512_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    const auto diff0 = (fiberWidth + context.yHigh[0]) - (context.yHigh[1] - 1) * multInv;
    auto       base  = _mm512_add_epi32(broadcast(context.yHigh[1]), _mm512_slli_epi32(lanes, 8));
    auto       diff  = _mm512_sub_epi32(broadcast(diff0), _mm512_mullo_epi32(lanes, broadcast(256u * multInv)));

    for (std::uint32_t chunk = 0; chunk < 65536; chunk += chunkRoots)
    {
        const auto chunkLen = (65536u - chunk < chunkRoots) ? (65536u - chunk) : chunkRoots;

        generateRoots(bufB, base, diff, chunkLen);
        clampToSlice<0>(bufB, context, verify);

        runForwardStage<1>(bufB, bufA, upper4);
        clampToSlice<1>(bufA, context, verify);

        runForwardStage<2>(bufA, bufB, upper5);
        clampToSlice<2>(bufB, context, verify);

        runForwardStage<3>(bufB, bufA, upper6);
        clampToSlice<3>(bufA, context, verify);

        runForwardStage<4>(bufA, bufB, upper7);
        evaluateLeaves(bufB, context, y1Bias, verify);
    }
}
