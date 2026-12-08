#include <ENCRYPTO_utils/channel.h>
#include <ENCRYPTO_utils/rcvthread.h>
#include <ENCRYPTO_utils/sndthread.h>
#include <ENCRYPTO_utils/thread.h>

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <thread>

namespace {
struct Observation {
    std::queue<rcv_ctx*>* queue = nullptr;
    std::mutex* mutex = nullptr;
    CEvent* fin = nullptr;
    bool inject_before_fin_read = false;
    unsigned injections = 0;
} observed;

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

void enqueue(uint64_t value) {
    auto* frame = static_cast<rcv_ctx*>(std::malloc(sizeof(rcv_ctx)));
    frame->rcvbytes = sizeof(value);
    frame->buf = static_cast<uint8_t*>(std::malloc(sizeof(value)));
    std::memcpy(frame->buf, &value, sizeof(value));
    std::lock_guard<std::mutex> lock(*observed.mutex);
    observed.queue->push(frame);
}

uint64_t receive(channel& pipe) {
    uint8_t* bytes = pipe.blocking_receive();
    uint64_t value;
    std::memcpy(&value, bytes, sizeof(value));
    std::free(bytes);
    return value;
}

struct Fixture {
    CLock lock;
    RcvThread receiver{nullptr, &lock};
    SndThread sender{nullptr, &lock};
    channel pipe{42, &receiver, &sender};
};

void test_states_and_drain() {
    Fixture fixture;
    require(fixture.pipe.is_alive(), "empty open channel must remain alive");
    enqueue(11);
    require(fixture.pipe.is_alive(), "queued open channel must remain alive");
    require(receive(fixture.pipe) == 11, "payload changed");
    enqueue(12);
    enqueue(13);
    observed.fin->Set();
    require(fixture.pipe.is_alive(), "FIN must not discard queued data");
    require(receive(fixture.pipe) == 12, "first pending payload changed");
    require(fixture.pipe.is_alive(), "last pending frame must remain readable");
    require(receive(fixture.pipe) == 13, "last pending payload changed");
    require(!fixture.pipe.is_alive(), "drained finished channel must close");
}

void test_payload_and_fin_between_reads() {
    Fixture fixture;
    observed.injections = 0;
    observed.inject_before_fin_read = true;
    // The hook delivers a frame and FIN immediately before IsSet reads FIN.
    // Old queue-first code has already cached "empty" and incorrectly closes;
    // FIN-first code sees the new queued frame and must remain alive.
    const bool alive = fixture.pipe.is_alive();
    require(observed.injections == 1, "race injection hook was not called");
    require(alive, "lost final payload: channel reported EOF with queued data");
    require(fixture.pipe.data_available(), "injected payload was discarded");
    require(receive(fixture.pipe) == 0x123456789abcdef0ULL,
            "injected payload changed");
    require(!fixture.pipe.is_alive(), "channel did not close after draining");
}

void test_concurrent_four_block_drain() {
    constexpr unsigned sessions = 200;
    size_t missing = 0;
    for (unsigned session = 0; session < sessions; ++session) {
        Fixture fixture;
        std::atomic<bool> start{false};
        std::thread producer([&] {
            while (!start.load(std::memory_order_acquire))
                std::this_thread::yield();
            for (unsigned block = 0; block < 4; ++block) {
                enqueue(block);
                std::this_thread::yield();
            }
            observed.fin->Set();
        });
        start.store(true, std::memory_order_release);
        unsigned received = 0;
        bool ordered = true;
        while (fixture.pipe.is_alive()) {
            if (fixture.pipe.data_available()) {
                ordered &= receive(fixture.pipe) == received;
                ++received;
            } else {
                std::this_thread::yield();
            }
        }
        producer.join();
        missing += received != 4 || !ordered;
    }
    require(missing == 0, "concurrent drain lost or reordered a frame");
    std::cout << "concurrent FIN sessions=" << sessions << " errors=" << missing << '\n';
}
} // namespace

extern "C" std::queue<rcv_ctx*>*
__real__ZN9RcvThread12add_listenerEhP6CEventS1_(RcvThread*, uint8_t, CEvent*, CEvent*);
extern "C" std::queue<rcv_ctx*>*
__wrap__ZN9RcvThread12add_listenerEhP6CEventS1_(
    RcvThread* receiver, uint8_t id, CEvent* arrived, CEvent* finished) {
    auto* queue = __real__ZN9RcvThread12add_listenerEhP6CEventS1_(
        receiver, id, arrived, finished);
    observed = {queue, &receiver->get_listener_mutex(id), finished, false, 0};
    return queue;
}

extern "C" bool __real__ZNK6CEvent5IsSetEv(const CEvent*);
extern "C" bool __wrap__ZNK6CEvent5IsSetEv(const CEvent* event) {
    if (event == observed.fin && observed.inject_before_fin_read) {
        observed.inject_before_fin_read = false;
        ++observed.injections;
        enqueue(0x123456789abcdef0ULL);
        observed.fin->Set();
    }
    return __real__ZNK6CEvent5IsSetEv(event);
}

int main() {
    try {
        test_states_and_drain();
        test_payload_and_fin_between_reads();
        test_concurrent_four_block_drain();
        std::cout << "channel FIN ordering regression passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
