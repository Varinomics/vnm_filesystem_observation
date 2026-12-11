#include "vnm_direct_native_backend_p.h"
#include "vnm_native_test_hooks_p.h"

#include <condition_variable>
#include <mutex>

namespace vnm::filesystem_observation::detail {

struct Direct_native_backend::Impl
{
    std::mutex mutex;
    std::condition_variable changed;
    bool wake_pending = false;
};

Direct_native_backend::Direct_native_backend()
:
    m_impl(std::make_unique<Impl>())
{}

Direct_native_backend::~Direct_native_backend() = default;

bool Direct_native_backend::arm(uint64_t, const QString&, QString& error)
{
#ifdef VNM_FILESYSTEM_OBSERVATION_TEST_HOOKS
    ++native_test_hooks::registration_attempts;
#endif
    // Browser file handles do not provide this native notification contract.
    // Keep the existing service's incomplete-coverage and reconciliation path.
    error = QStringLiteral("Native filesystem notifications are unavailable in the browser");
    return false;
}

void Direct_native_backend::retire(uint64_t)
{}

bool Direct_native_backend::identity_matches(uint64_t) const
{
    return false;
}

Native_wait_result Direct_native_backend::wait(std::chrono::milliseconds timeout)
{
    std::unique_lock lock(m_impl->mutex);
    const auto ready = [this] { return m_impl->wake_pending; };
    if (timeout == std::chrono::milliseconds::max()) {
        m_impl->changed.wait(lock, ready);
    }
    else {
        m_impl->changed.wait_for(lock, timeout, ready);
    }
    m_impl->wake_pending = false;
    return {};
}

void Direct_native_backend::wake()
{
    {
        const std::lock_guard lock(m_impl->mutex);
        m_impl->wake_pending = true;
    }
    m_impl->changed.notify_one();
}

size_t Direct_native_backend::allocated_registrations() const
{
    return 0;
}

size_t Direct_native_backend::allocated_bytes() const
{
    return 0;
}

native_loss_counts_t Direct_native_backend::loss_counts() const
{
    return {};
}

size_t Direct_native_backend::registration_bytes(const QString&)
{
    return 0;
}

} // namespace vnm::filesystem_observation::detail
