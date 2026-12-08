#pragma once

#include "additive_share_msb.h"
#include "arithmetic_mul.h"

#include <ENCRYPTO_utils/crypto/crypto.h>
#include <abycore/aby/abyparty.h>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <exception>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <span>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

struct MulMsbResult {
    std::vector<uint8_t> result_bits;
    MulMsbPhaseStats mul;
    MulMsbPhaseStats msb;
    double local_share_combine_ms = 0;
};

// One-query ABY MUL+MSB bit-extraction protocol.
//
// SERVER owns a fresh uniform mask a. CLIENT owns b=x-a from HE and
// m=2^(15-k) for a real bin (m=0 for a dummy bin). ABY arithmetic sharing
// first produces p_server+p_client=a*m. The parties then form
//
//   q_server = p_server,
//   q_client = p_client + b*m,
//
// hence q_server+q_client=x*m modulo 2^16. For a real bin, MSB(x*m) is
// bit k of x; for a dummy bin it is zero. Let u and v be the low 15 bits of
// q_server and q_client. The carry into bit 15 is
//
//   [u+v >= 2^15] = [u > (2^15-1-v)] = [u > NOT_15(v)].
//
// The S_BOOL millionaire circuit evaluates that strict comparison and XORs
// the carry with both local top bits. Only CLIENT receives the output.
//
// The arithmetic MUL phase runs while HE is in flight. After it finishes, the
// input-independent S_BOOL setup starts immediately and waits at role-specific
// callback gates until q_server/q_client become available. ABYParty is owned
// by one actor thread for its entire lifecycle; FinishServer/FinishClient bind
// the late inputs from the caller thread because dispatching them to the
// blocked actor would deadlock.
//
// This semi-honest prototype supports one in-flight query and does not bind the
// HE and ABY sockets with a shared query nonce.
class MulMsbBitExtraction final {
  public:
    MulMsbBitExtraction(e_role role, const std::string &address, uint16_t port,
                        uint32_t lanes)
        : role_(role), address_(address), port_(port), lanes_(lanes),
          msb_phase_(role, lanes) {
        if (lanes_ == 0)
            throw std::invalid_argument("MUL+MSB lanes must be positive");
        std::promise<void> ready;
        std::future<void> ready_future = ready.get_future();
        worker_ = std::thread(
            [this, ready = std::move(ready)]() mutable {
                WorkerMain(std::move(ready));
            });
        try {
            ready_future.get();
        } catch (...) {
            if (worker_.joinable())
                worker_.join();
            throw;
        }
    }

    ~MulMsbBitExtraction() {
        msb_phase_.CancelActive(std::make_exception_ptr(
            std::runtime_error("MUL+MSB protocol is shutting down")));
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            stop_worker_ = true;
        }
        queue_cv_.notify_one();
        if (worker_.joinable())
            worker_.join();
    }

    MulMsbBitExtraction(const MulMsbBitExtraction &) = delete;
    MulMsbBitExtraction &operator=(const MulMsbBitExtraction &) = delete;

    MulMsbPhaseStats ConnectAndBaseOTs() {
        if (!OnWorker())
            return Dispatch([this]() { return ConnectAndBaseOTs(); });
        RequireState(State::Created, "ConnectAndBaseOTs");

        const auto wall_start = Clock::now();
        party_->ConnectAndBaseOTs();

        MulMsbPhaseStats stats;
        stats.wall_ms =
            std::chrono::duration<double, std::milli>(Clock::now() - wall_start)
                .count();
        stats.network_ms = party_->GetTiming(P_NETWORK);
        stats.base_ot_ms = party_->GetTiming(P_BASE_OT);
        stats.base_ot_sent = party_->GetSentData(P_BASE_OT);
        state_ = State::BaseOtsReady;
        return stats;
    }

    MulProductShares
    RunMulAndPrepareMsb(const std::vector<uint16_t> &local_operand_a_or_m) {
        if (!OnWorker()) {
            return Dispatch([this, local_operand_a_or_m]() {
                return RunMulAndPrepareMsb(local_operand_a_or_m);
            });
        }
        RequireState(State::BaseOtsReady, "RunMulAndPrepareMsb");
        MulProductShares product_shares = mul_msb_detail::ArithmeticMulPhase::Run(
            *party_, role_, lanes_, local_operand_a_or_m);
        state_ = State::MulComplete;
        PrepareMsbSetup();
        return product_shares;
    }

    static uint16_t MultiplierForBit(uint8_t bit_index) {
        if (bit_index >= kBitLength)
            throw std::invalid_argument("MUL+MSB bit index must be below 16");
        return static_cast<uint16_t>(
            uint32_t{1} << (kBitLength - 1U - bit_index));
    }

    static constexpr uint16_t DummyMultiplier() noexcept { return 0; }

    MulMsbResult FinishServer(MulProductShares product_shares) {
        if (role_ != SERVER)
            throw std::logic_error("FinishServer requires the SERVER role");
        ValidateSize(product_shares.local_product_share_p, "SERVER product share");

        mul_msb_detail::MsbPhaseResult msb_result =
            ExtractMsb(product_shares.local_product_share_p);
        if (!msb_result.result_bits.empty())
            throw std::runtime_error("SERVER received clear MUL+MSB output");

        MulMsbResult result;
        result.mul = product_shares.stats;
        result.msb = msb_result.stats;
        return result;
    }

    MulMsbResult
    FinishClient(MulProductShares product_shares,
                 std::span<const uint16_t> he_share_b,
                 std::span<const uint16_t> multiplier_m) {
        if (role_ != CLIENT)
            throw std::logic_error("FinishClient requires the CLIENT role");
        ValidateSize(product_shares.local_product_share_p, "CLIENT product share");
        if (he_share_b.size() != lanes_ || multiplier_m.size() != lanes_)
            throw std::invalid_argument("MUL+MSB client lane count mismatch");

        const auto combine_start = Clock::now();
        std::vector<uint16_t> local_share_q =
            std::move(product_shares.local_product_share_p);
        for (uint32_t lane = 0; lane < lanes_; ++lane) {
            const uint32_t b_times_m =
                static_cast<uint32_t>(he_share_b[lane]) *
                static_cast<uint32_t>(multiplier_m[lane]);
            local_share_q[lane] = static_cast<uint16_t>(
                static_cast<uint32_t>(local_share_q[lane]) + b_times_m);
        }
        const double combine_ms =
            std::chrono::duration<double, std::milli>(
                Clock::now() - combine_start)
                .count();

        mul_msb_detail::MsbPhaseResult msb_result = ExtractMsb(local_share_q);
        if (msb_result.result_bits.size() != lanes_)
            throw std::runtime_error("unexpected MUL+MSB output size");

        MulMsbResult result;
        result.result_bits = std::move(msb_result.result_bits);
        result.mul = product_shares.stats;
        result.msb = msb_result.stats;
        result.local_share_combine_ms = combine_ms;
        return result;
    }

  private:
    // Bind q directly from the caller thread. The actor is intentionally
    // blocked at the late-input callback, so dispatching this call would
    // deadlock.
    mul_msb_detail::MsbPhaseResult
    ExtractMsb(const std::vector<uint16_t> &local_share_q) {
        if (OnWorker())
            throw std::logic_error(
                "callback MSB phase cannot wait on its actor thread");
        return msb_phase_.BindSharesAndFinish(local_share_q);
    }
    // Prepare the S_BOOL GT/MSB phase before q is available. The actor builds the
    // circuit and enters ExecCircuit(), which completes P_SETUP before
    // blocking at a depth-zero Boolean callback.
    std::shared_future<void> PrepareMsbSetup() {
        RequireState(State::MulComplete, "PrepareMsbSetup");

        std::shared_future<void> setup_ready = msb_phase_.Prepare();
        state_ = State::MsbSetupQueued;
        try {
            EnqueueDetached([this]() { ExecutePreparedMsbPhase(); });
        } catch (...) {
            state_ = State::Failed;
            msb_phase_.FailActive(std::current_exception());
            throw;
        }
        return setup_ready;
    }
    static constexpr uint32_t kBitLength =
        mul_msb_detail::kMulMsbBitLength;
    using Clock = std::chrono::steady_clock;

    enum class State {
        Created,
        BaseOtsReady,
        MulComplete,
        MsbSetupQueued,
        MsbPhaseRunning,
        Finished,
        Failed,
    };

    bool OnWorker() const {
        return std::this_thread::get_id() == worker_id_;
    }

    template <typename Function>
    auto Dispatch(Function &&function)
        -> std::invoke_result_t<std::decay_t<Function>> {
        using Result = std::invoke_result_t<std::decay_t<Function>>;
        auto task = std::make_shared<std::packaged_task<Result()>>(
            std::forward<Function>(function));
        std::future<Result> result = task->get_future();
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            if (stop_worker_)
                throw std::logic_error("MUL+MSB worker is stopped");
            tasks_.emplace_back([task]() { (*task)(); });
        }
        queue_cv_.notify_one();
        return result.get();
    }

    void EnqueueDetached(std::function<void()> task) {
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            if (stop_worker_)
                throw std::logic_error("MUL+MSB worker is stopped");
            tasks_.emplace_back(std::move(task));
        }
        queue_cv_.notify_one();
    }

    void ExecutePreparedMsbPhase() noexcept {
        try {
            RequireState(State::MsbSetupQueued, "ExecutePreparedMsbPhase");
            state_ = State::MsbPhaseRunning;
            mul_msb_detail::MsbPhaseResult result = msb_phase_.ExecutePrepared(*party_);
            state_ = State::Finished;
            msb_phase_.CompletePrepared(std::move(result));
        } catch (...) {
            state_ = State::Failed;
            msb_phase_.FailActive(std::current_exception());
        }
    }

    void WorkerMain(std::promise<void> ready) {
        worker_id_ = std::this_thread::get_id();
        try {
            party_ = std::make_unique<ABYParty>(
                role_, address_, port_, get_sec_lvl(128), kBitLength,
                kAbyOtThreads, MT_OT);
            ready.set_value();
        } catch (...) {
            ready.set_exception(std::current_exception());
            return;
        }

        while (true) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lock(queue_mutex_);
                queue_cv_.wait(lock, [this]() {
                    return stop_worker_ || !tasks_.empty();
                });
                if (stop_worker_ && tasks_.empty())
                    break;
                task = std::move(tasks_.front());
                tasks_.pop_front();
            }
            task();
        }

        party_.reset();
    }

    void RequireState(State expected, const char *operation) const {
        if (state_ != expected)
            throw std::logic_error(std::string(operation) +
                                   " called in an invalid protocol state");
    }

    void ValidateSize(const std::vector<uint16_t> &values,
                      const char *label) const {
        if (values.size() != lanes_)
            throw std::invalid_argument(std::string(label) +
                                        " lane count mismatch");
    }

    e_role role_;
    std::string address_;
    uint16_t port_;
    uint32_t lanes_;
    mul_msb_detail::AdditiveShareMsbPhase msb_phase_;
    std::unique_ptr<ABYParty> party_;
    State state_ = State::Created;
    std::thread worker_;
    std::thread::id worker_id_;
    std::mutex queue_mutex_;
    std::condition_variable queue_cv_;
    std::deque<std::function<void()>> tasks_;
    bool stop_worker_ = false;
};
