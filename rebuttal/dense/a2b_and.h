#pragma once

#include "arithmetic_mul.h"

#include <abycore/aby/abyparty.h>
#include <abycore/circuit/arithmeticcircuits.h>
#include <abycore/circuit/booleancircuits.h>
#include <abycore/circuit/share.h>
#include <abycore/sharing/sharing.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

struct A2BAndResult {
    std::vector<uint8_t> selected_bits;
    MulMsbPhaseStats stats;
};

// A2B+AND extraction: additive shares -> A2B -> selector AND.
// Persistent Connect/BaseOT is separate so it remains outside measured E2E.
class A2BAnd final {
  public:
    A2BAnd(e_role role, const std::string &address, uint16_t port,
           uint32_t lanes)
        : role_(role), lanes_(lanes),
          party_(std::make_unique<ABYParty>(
              role, address, port, get_sec_lvl(128), kBitLength,
              kAbyOtThreads,
              MT_OT)) {
        if (lanes_ == 0)
            throw std::invalid_argument("A2B+AND lanes must be positive");
    }

    A2BAnd(const A2BAnd &) = delete;
    A2BAnd &operator=(const A2BAnd &) = delete;

    MulMsbPhaseStats ConnectAndBaseOTs() {
        if (state_ != State::Fresh)
            throw std::logic_error("A2B+AND setup called twice");
        const auto wall_start = Clock::now();
        party_->ConnectAndBaseOTs();
        MulMsbPhaseStats stats;
        stats.wall_ms = ElapsedMs(wall_start);
        stats.network_ms = party_->GetTiming(P_NETWORK);
        stats.base_ot_ms = party_->GetTiming(P_BASE_OT);
        stats.base_ot_sent = party_->GetSentData(P_BASE_OT);
        state_ = State::Ready;
        return stats;
    }

    A2BAndResult Run(const std::vector<uint16_t> &local_share,
                     const std::vector<uint16_t> &client_selector) {
        if (state_ != State::Ready)
            throw std::logic_error(
                "A2B+AND Run requires completed persistent setup");
        ValidateSize(local_share, "arithmetic share");
        ValidateSize(client_selector, "one-hot selector");
        const auto wall_start = Clock::now();

        auto &sharings = party_->GetSharings();
        Circuit *ac = sharings[S_ARITH]->GetCircuitBuildRoutine();
        auto *bc = static_cast<BooleanCircuit *>(
            sharings[S_BOOL]->GetCircuitBuildRoutine());
        auto *yc = static_cast<BooleanCircuit *>(
            sharings[S_YAO]->GetCircuitBuildRoutine());

        std::unique_ptr<share> arithmetic_share(ac->PutSharedSIMDINGate(
            lanes_, const_cast<uint16_t *>(local_share.data()), kBitLength));
        std::unique_ptr<share> selector;
        if (role_ == CLIENT) {
            selector.reset(bc->PutSIMDINGate(
                lanes_, const_cast<uint16_t *>(client_selector.data()),
                kBitLength, CLIENT));
        } else {
            selector.reset(bc->PutDummySIMDINGate(lanes_, kBitLength));
        }
        std::unique_ptr<share> binary_share(
            bc->PutA2BGate(arithmetic_share.get(), yc));
        std::unique_ptr<share> selected(
            bc->PutANDGate(binary_share.get(), selector.get()));
        std::unique_ptr<share> output(
            bc->PutOUTGate(selected.get(), CLIENT));
        party_->ExecCircuit();

        A2BAndResult result;
        if (role_ == CLIENT) {
            uint32_t *clear = nullptr;
            uint32_t bit_length = 0;
            uint32_t output_lanes = 0;
            output->get_clear_value_vec(&clear, &bit_length, &output_lanes);
            if (clear == nullptr || bit_length != kBitLength ||
                output_lanes != lanes_) {
                std::free(clear);
                throw std::runtime_error(
                    "unexpected A2B+AND output dimensions");
            }
            result.selected_bits.resize(lanes_);
            for (uint32_t lane = 0; lane < lanes_; ++lane) {
                const uint16_t expected = client_selector[lane];
                result.selected_bits[lane] = static_cast<uint8_t>(
                    expected != 0U &&
                    static_cast<uint16_t>(clear[lane]) == expected);
            }
            std::free(clear);
        }
        result.stats.wall_ms = ElapsedMs(wall_start);
        result.stats.setup_ms = party_->GetTiming(P_SETUP);
        result.stats.online_ms = party_->GetTiming(P_ONLINE);
        result.stats.online_active_ms = result.stats.online_ms;
        result.stats.prestarted_wall_ms = result.stats.wall_ms;
        result.stats.total_ms = party_->GetTiming(P_TOTAL);
        result.stats.setup_sent = party_->GetSentData(P_SETUP);
        result.stats.online_sent = party_->GetSentData(P_ONLINE);
        state_ = State::Finished;
        return result;
    }

  private:
    static constexpr uint32_t kBitLength = 16;
    using Clock = std::chrono::steady_clock;
    enum class State { Fresh, Ready, Finished };

    static double ElapsedMs(Clock::time_point start) {
        return std::chrono::duration<double, std::milli>(Clock::now() - start)
            .count();
    }

    void ValidateSize(const std::vector<uint16_t> &values,
                      const char *label) const {
        if (values.size() != lanes_)
            throw std::invalid_argument(std::string(label) +
                                        " lane count mismatch");
    }

    e_role role_;
    uint32_t lanes_;
    std::unique_ptr<ABYParty> party_;
    State state_ = State::Fresh;
};
