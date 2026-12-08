#pragma once

#include <ENCRYPTO_utils/crypto/crypto.h>
#include <abycore/aby/abyparty.h>
#include <abycore/circuit/arithmeticcircuits.h>
#include <abycore/circuit/share.h>
#include <abycore/sharing/sharing.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

// This is ABY's internal OT setup/extension parallelism. It is independent
// of the single protocol actor thread that serializes access to ABYParty.
inline constexpr uint32_t kAbyOtThreads = 1;

// Shared by the arithmetic and Boolean phases; MSB-only fields remain zero
// for the arithmetic phase.
struct MulMsbPhaseStats {
    double wall_ms = 0;
    double network_ms = 0;
    double base_ot_ms = 0;
    double setup_ms = 0;
    double online_ms = 0;
    // Callback-backed late input starts ABY's online timer before the real
    // q-share is available. Keep the raw ABY value above, and separately
    // expose the input wait and the active online work after that wait.
    double online_input_wait_ms = 0;
    double online_active_ms = 0;
    double setup_ready_wall_ms = 0;
    double prestarted_wall_ms = 0;
    double total_ms = 0;

    uint64_t base_ot_sent = 0;
    uint64_t setup_sent = 0;
    uint64_t online_sent = 0;
};

struct MulProductShares {
    std::vector<uint16_t> local_product_share_p;
    MulMsbPhaseStats stats;
};

namespace mul_msb_detail {

inline constexpr uint32_t kMulMsbBitLength = 16;
using MulMsbClock = std::chrono::steady_clock;

inline MulMsbPhaseStats CapturePhaseStats(
    ABYParty &party, MulMsbClock::time_point wall_start) {
    MulMsbPhaseStats stats;
    stats.wall_ms =
        std::chrono::duration<double, std::milli>(MulMsbClock::now() -
                                                  wall_start)
            .count();
    stats.setup_ms = party.GetTiming(P_SETUP);
    stats.online_ms = party.GetTiming(P_ONLINE);
    stats.online_active_ms = stats.online_ms;
    stats.prestarted_wall_ms = stats.wall_ms;
    stats.total_ms = party.GetTiming(P_TOTAL);
    stats.setup_sent = party.GetSentData(P_SETUP);
    stats.online_sent = party.GetSentData(P_ONLINE);
    return stats;
}

// Builds and executes only the S_ARITH a*m circuit. The caller owns the
// ABYParty and is responsible for serializing access to it.
class ArithmeticMulPhase final {
  public:
    static MulProductShares
    Run(ABYParty &party, e_role role, uint32_t lanes,
        const std::vector<uint16_t> &local_operand_a_or_m) {
        const auto wall_start = MulMsbClock::now();
        if (local_operand_a_or_m.size() != lanes) {
            throw std::invalid_argument(
                "arithmetic MUL operand a/m lane count mismatch");
        }

        std::vector<uint16_t> local_operand_copy(local_operand_a_or_m);
        auto &sharings = party.GetSharings();
        Circuit *ac = sharings[S_ARITH]->GetCircuitBuildRoutine();

        std::vector<uint16_t> zero_operand(lanes, 0);
        std::unique_ptr<share> server_input_a(ac->PutSharedSIMDINGate(
            lanes,
            role == SERVER ? local_operand_copy.data() : zero_operand.data(),
            kMulMsbBitLength));

        std::unique_ptr<share> client_input_m;
        if (role == CLIENT) {
            client_input_m.reset(ac->PutSIMDINGate(
                lanes, local_operand_copy.data(), kMulMsbBitLength, CLIENT));
        } else {
            client_input_m.reset(
                ac->PutDummySIMDINGate(lanes, kMulMsbBitLength));
        }

        std::unique_ptr<share> product_a_times_m(
            ac->PutMULGate(server_input_a.get(), client_input_m.get()));
        std::unique_ptr<share> shared_product_p(
            ac->PutSharedOUTGate(product_a_times_m.get()));

        party.ExecCircuit();

        MulProductShares result;
        result.local_product_share_p =
            ExtractUint16Vector(shared_product_p.get(), lanes);
        result.stats = CapturePhaseStats(party, wall_start);

        // All share wrappers must be gone before Reset invalidates their gate
        // ids. The explicit reset happens after the output values are copied.
        shared_product_p.reset();
        product_a_times_m.reset();
        client_input_m.reset();
        server_input_a.reset();
        party.Reset();
        result.stats.wall_ms =
            std::chrono::duration<double, std::milli>(MulMsbClock::now() -
                                                      wall_start)
                .count();
        return result;
    }

  private:
    static std::vector<uint16_t> ExtractUint16Vector(share *output,
                                                      uint32_t lanes) {
        uint32_t *clear = nullptr;
        uint32_t bitlen = 0;
        uint32_t nvals = 0;
        output->get_clear_value_vec(&clear, &bitlen, &nvals);
        if (clear == nullptr || bitlen != kMulMsbBitLength ||
            nvals != lanes) {
            std::free(clear);
            throw std::runtime_error(
                "unexpected ABY shared-output dimensions");
        }

        std::vector<uint16_t> values(lanes);
        for (uint32_t lane = 0; lane < lanes; ++lane)
            values[lane] = static_cast<uint16_t>(clear[lane]);
        std::free(clear);
        return values;
    }
};

} // namespace mul_msb_detail
