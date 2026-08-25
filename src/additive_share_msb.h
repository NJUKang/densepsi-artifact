#pragma once

#include "arithmetic_mul.h"

#include <abycore/circuit/booleancircuits.h>
#include <abycore/circuit/share.h>
#include <abycore/sharing/sharing.h>

#include <algorithm>
#include <array>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <future>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <utility>
#include <vector>

namespace mul_msb_detail {

struct MsbPhaseResult {
    // Only CLIENT receives clear result bits. This vector is empty on SERVER.
    std::vector<uint8_t> result_bits;
    MulMsbPhaseStats stats;
};

// Executes the S_BOOL MSB phase over additive shares q_server+q_client.
// ABYParty ownership, actor scheduling, and the overall protocol state remain
// with MulMsbBitExtraction. This object owns only the prepared MSB execution
// and its late-input callback lifecycle.
class AdditiveShareMsbPhase final {
  public:
    AdditiveShareMsbPhase(e_role role, uint32_t lanes)
        : role_(role), lanes_(lanes) {}

    AdditiveShareMsbPhase(const AdditiveShareMsbPhase &) = delete;
    AdditiveShareMsbPhase &
    operator=(const AdditiveShareMsbPhase &) = delete;

    std::shared_future<void> Prepare() {
        auto execution = std::make_shared<Execution>();
        execution->role = role_;
        execution->lanes = lanes_;
        execution->phase_start = MulMsbClock::now();
        for (uint32_t bit = 0; bit < kMulMsbBitLength; ++bit) {
            execution->bindings[bit] =
                LateBitBinding{execution.get(), bit, SERVER};
            execution->bindings[kMulMsbBitLength + bit] =
                LateBitBinding{execution.get(), bit, CLIENT};
        }

        {
            std::lock_guard<std::mutex> lock(active_execution_mutex_);
            if (active_execution_) {
                throw std::logic_error(
                    "MUL+MSB extraction is already prepared");
            }
            active_execution_ = execution;
        }
        return execution->setup_ready;
    }

    // Called only by the facade's ABY actor thread. ExecCircuit deliberately
    // blocks at the depth-zero callbacks until BindSharesAndFinish supplies q
    // from a caller thread.
    MsbPhaseResult ExecutePrepared(ABYParty &party) {
        const std::shared_ptr<Execution> execution = ActiveExecution();
        if (!execution) {
            throw std::logic_error(
                "MSB execution requires a prepared phase");
        }

        const auto wall_start = MulMsbClock::now();
        {
            std::lock_guard<std::mutex> lock(execution->mutex);
            execution->phase_start = wall_start;
        }

        auto &sharings = party.GetSharings();
        auto *bc = static_cast<BooleanCircuit *>(
            sharings[S_BOOL]->GetCircuitBuildRoutine());

        std::unique_ptr<share> zero(
            bc->PutSIMDCONSGate(lanes_, static_cast<UGATE_T>(0), 1));
        std::unique_ptr<share> server_q(
            new boolshare(kMulMsbBitLength, bc));
        std::unique_ptr<share> client_q(
            new boolshare(kMulMsbBitLength, bc));
        const std::vector<uint32_t> dummy_parent{zero->get_wire_id(0)};

        for (uint32_t bit = 0; bit < kMulMsbBitLength; ++bit) {
            const uint32_t server_wire = bc->PutCallbackGate(
                dummy_parent, 0, &LateBooleanShareCallback,
                static_cast<void *>(&execution->bindings[bit]), lanes_);
            const uint32_t client_wire = bc->PutCallbackGate(
                dummy_parent, 0, &LateBooleanShareCallback,
                static_cast<void *>(
                    &execution->bindings[kMulMsbBitLength + bit]),
                lanes_);
            server_q->set_wire_id(bit, server_wire);
            client_q->set_wire_id(bit, client_wire);
        }

        std::unique_ptr<share> output =
            BuildGtMsbOutput(bc, server_q.get(), client_q.get());

        party.ExecCircuit();

        MsbPhaseResult result;
        if (role_ == CLIENT)
            result.result_bits = ExtractBits(output.get());
        result.stats = CapturePhaseStats(party, wall_start);
        const auto finish_time = MulMsbClock::now();
        {
            std::lock_guard<std::mutex> lock(execution->mutex);
            result.stats.prestarted_wall_ms =
                std::chrono::duration<double, std::milli>(
                    finish_time - execution->phase_start)
                    .count();
            if (execution->late_input_wait_started) {
                result.stats.setup_ready_wall_ms =
                    std::chrono::duration<double, std::milli>(
                        execution->late_input_wait_start -
                        execution->phase_start)
                        .count();
            }
            if (execution->late_input_wait_started &&
                execution->late_input_wait_finished) {
                result.stats.online_input_wait_ms =
                    std::chrono::duration<double, std::milli>(
                        execution->late_input_wait_end -
                        execution->late_input_wait_start)
                        .count();
            }
            result.stats.online_active_ms =
                std::max(0.0, result.stats.online_ms -
                                  result.stats.online_input_wait_ms);
            if (execution->late_input_bound) {
                result.stats.wall_ms =
                    std::chrono::duration<double, std::milli>(
                        finish_time - execution->late_input_bound_at)
                        .count();
            }
        }

        output.reset();
        client_q.reset();
        server_q.reset();
        zero.reset();
        return result;
    }

    // Called from the non-actor caller thread. Dispatching this operation to
    // the actor would deadlock because it is blocked in ExecutePrepared.
    MsbPhaseResult
    BindSharesAndFinish(const std::vector<uint16_t> &local_share_q) {
        if (local_share_q.size() != lanes_)
            throw std::invalid_argument("MSB input lane count mismatch");

        const std::shared_ptr<Execution> execution = ActiveExecution();
        if (!execution) {
            throw std::logic_error(
                "ExtractMsb requires RunMulAndPrepareMsb first");
        }

        bool cancelled = false;
        {
            std::lock_guard<std::mutex> lock(execution->mutex);
            cancelled = execution->cancelled;
            if (!cancelled) {
                if (execution->late_input_bind_claimed)
                    throw std::logic_error("MSB input already bound");
                execution->late_input_bind_claimed = true;
                execution->local_share_q = local_share_q;
                execution->late_input_bound_at = MulMsbClock::now();
                execution->late_input_bound = true;
            }
        }
        if (!cancelled)
            execution->cv.notify_all();
        return execution->completion.get();
    }

    void CompletePrepared(MsbPhaseResult result) {
        const std::shared_ptr<Execution> execution = ActiveExecution();
        if (!execution)
            throw std::logic_error("no prepared MSB execution to complete");
        CompleteExecution(execution, std::move(result));
    }

    void FailActive(std::exception_ptr error) noexcept {
        const std::shared_ptr<Execution> execution = ActiveExecution();
        if (execution)
            FailExecution(execution, error);
    }

    void CancelActive(std::exception_ptr error) noexcept {
        FailActive(error);
    }

  private:
    struct Execution;

    struct LateBitBinding {
        Execution *execution = nullptr;
        uint32_t bit = 0;
        e_role owner = SERVER;
    };

    struct Execution {
        Execution()
            : setup_ready(setup_promise.get_future().share()),
              completion(completion_promise.get_future().share()) {}

        e_role role = SERVER;
        uint32_t lanes = 0;
        std::array<LateBitBinding, 2U * kMulMsbBitLength> bindings{};
        std::mutex mutex;
        std::condition_variable cv;
        std::vector<uint16_t> local_share_q;
        bool late_input_bind_claimed = false;
        bool late_input_bound = false;
        bool cancelled = false;
        bool setup_signalled = false;
        bool completion_signalled = false;
        bool late_input_wait_started = false;
        bool late_input_wait_finished = false;
        MulMsbClock::time_point phase_start{};
        MulMsbClock::time_point late_input_wait_start{};
        MulMsbClock::time_point late_input_wait_end{};
        MulMsbClock::time_point late_input_bound_at{};
        std::promise<void> setup_promise;
        std::shared_future<void> setup_ready;
        std::promise<MsbPhaseResult> completion_promise;
        std::shared_future<MsbPhaseResult> completion;
    };

    std::shared_ptr<Execution> ActiveExecution() const {
        std::lock_guard<std::mutex> lock(active_execution_mutex_);
        return active_execution_;
    }

    static void LateBooleanShareCallback(GATE *gate, void *opaque) {
        auto *binding = static_cast<LateBitBinding *>(opaque);
        if (binding == nullptr || binding->execution == nullptr)
            throw std::runtime_error("invalid late Boolean input binding");
        Execution &execution = *binding->execution;

        std::unique_lock<std::mutex> lock(execution.mutex);
        if (execution.cancelled)
            throw std::runtime_error("late Boolean input was cancelled");
        if (!execution.late_input_wait_started) {
            execution.late_input_wait_started = true;
            execution.late_input_wait_start = MulMsbClock::now();
            execution.setup_signalled = true;
            execution.setup_promise.set_value();
        }
        execution.cv.wait(lock, [&execution]() {
            return execution.late_input_bound || execution.cancelled;
        });
        if (execution.cancelled)
            throw std::runtime_error("late Boolean input was cancelled");
        if (!execution.late_input_wait_finished) {
            execution.late_input_wait_finished = true;
            execution.late_input_wait_end = MulMsbClock::now();
        }

        if (execution.role == binding->owner) {
            for (uint32_t lane = 0; lane < execution.lanes; ++lane) {
                const auto bit = static_cast<UGATE_T>(
                    (execution.local_share_q[lane] >> binding->bit) & 1U);
                gate->gs.val[lane / GATE_T_BITS] |=
                    bit << (lane % GATE_T_BITS);
            }
        }
    }

    // Compute bit 15 of (q_server + q_client) mod 2^16. The carry into
    // the top bit equals q_server[0..14] > NOT(q_client[0..14]).
    static std::unique_ptr<share>
    BuildGtMsbOutput(BooleanCircuit *circuit, share *server_share_q,
                     share *client_share_q) {
        if (circuit == nullptr || server_share_q == nullptr ||
            client_share_q == nullptr) {
            throw std::invalid_argument("S_BOOL GT/MSB received a null input");
        }
        if (circuit->GetContext() != S_BOOL) {
            throw std::invalid_argument("GT/MSB requires an S_BOOL circuit");
        }
        if (server_share_q->get_bitlength() != kMulMsbBitLength ||
            client_share_q->get_bitlength() != kMulMsbBitLength) {
            throw std::invalid_argument("S_BOOL GT/MSB bit length mismatch");
        }

        std::vector<uint32_t> server_low_q;
        std::vector<uint32_t> complement_client_low_q;
        server_low_q.reserve(kMulMsbBitLength - 1U);
        complement_client_low_q.reserve(kMulMsbBitLength - 1U);
        for (uint32_t bit = 0; bit + 1U < kMulMsbBitLength; ++bit) {
            server_low_q.push_back(server_share_q->get_wire_id(bit));
            complement_client_low_q.push_back(
                circuit->PutINVGate(client_share_q->get_wire_id(bit)));
        }

        const uint32_t carry =
            circuit->PutGTGate(server_low_q, complement_client_low_q);
        uint32_t msb_wire = circuit->PutXORGate(
            server_share_q->get_wire_id(kMulMsbBitLength - 1U),
            client_share_q->get_wire_id(kMulMsbBitLength - 1U));
        msb_wire = circuit->PutXORGate(msb_wire, carry);

        std::unique_ptr<share> client_output_bit(new boolshare(1, circuit));
        client_output_bit->set_wire_id(0, msb_wire);
        return std::unique_ptr<share>(
            circuit->PutOUTGate(client_output_bit.get(), CLIENT));
    }

    std::vector<uint8_t> ExtractBits(share *output) const {
        uint32_t *clear = nullptr;
        uint32_t bitlen = 0;
        uint32_t nvals = 0;
        output->get_clear_value_vec(&clear, &bitlen, &nvals);
        if (clear == nullptr || bitlen != 1 || nvals != lanes_) {
            std::free(clear);
            throw std::runtime_error("unexpected ABY bit-output dimensions");
        }

        std::vector<uint8_t> bits(lanes_);
        for (uint32_t lane = 0; lane < lanes_; ++lane)
            bits[lane] = static_cast<uint8_t>(clear[lane] & 1U);
        std::free(clear);
        return bits;
    }

    static void CompleteExecution(
        const std::shared_ptr<Execution> &execution,
        MsbPhaseResult result) {
        bool signal = false;
        {
            std::lock_guard<std::mutex> lock(execution->mutex);
            if (!execution->completion_signalled) {
                execution->completion_signalled = true;
                signal = true;
            }
        }
        if (signal)
            execution->completion_promise.set_value(std::move(result));
    }

    static void FailExecution(
        const std::shared_ptr<Execution> &execution,
        std::exception_ptr error) noexcept {
        bool signal_setup = false;
        bool signal_completion = false;
        {
            std::lock_guard<std::mutex> lock(execution->mutex);
            execution->cancelled = true;
            if (!execution->setup_signalled) {
                execution->setup_signalled = true;
                signal_setup = true;
            }
            if (!execution->completion_signalled) {
                execution->completion_signalled = true;
                signal_completion = true;
            }
        }
        execution->cv.notify_all();
        try {
            if (signal_setup)
                execution->setup_promise.set_exception(error);
        } catch (...) {
        }
        try {
            if (signal_completion)
                execution->completion_promise.set_exception(error);
        } catch (...) {
        }
    }

    e_role role_;
    uint32_t lanes_;
    mutable std::mutex active_execution_mutex_;
    std::shared_ptr<Execution> active_execution_;
};

} // namespace mul_msb_detail
