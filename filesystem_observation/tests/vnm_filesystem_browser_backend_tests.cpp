#include "vnm_direct_native_backend_p.h"
#include "vnm_direct_native_drain_p.h"

#include <QtTest>

#include <chrono>
#include <future>

using namespace std::chrono_literals;
namespace detail = vnm::filesystem_observation::detail;

class Filesystem_browser_backend_tests : public QObject
{
    Q_OBJECT

private slots:
    void refused_coverage_retains_no_registration();
    void wake_before_wait_is_retained_and_coalesced();
    void blocked_wait_can_be_woken();
    void timeout_does_not_invent_changes();
    void drain_shutdown_before_any_registration();
    void drain_shutdown_after_refused_registration();
};

void Filesystem_browser_backend_tests::refused_coverage_retains_no_registration()
{
    detail::Direct_native_backend backend;
    QString error;
    QVERIFY(!backend.arm(1, QStringLiteral("/documents"), error));
    QVERIFY(error.contains(QStringLiteral("unavailable")));
    QVERIFY(!backend.identity_matches(1));
    QCOMPARE(backend.allocated_registrations(), size_t(0));
    QCOMPARE(backend.allocated_bytes(), size_t(0));
    QCOMPARE(backend.registration_bytes(QStringLiteral("/documents")), size_t(0));
    backend.retire(1);
    backend.retire(1);
    QCOMPARE(backend.allocated_registrations(), size_t(0));
    QCOMPARE(backend.loss_counts().kernel_overflows, uint64_t(0));
    QCOMPARE(backend.loss_counts().decoder_budget_losses, uint64_t(0));
}

void Filesystem_browser_backend_tests::wake_before_wait_is_retained_and_coalesced()
{
    detail::Direct_native_backend backend;
    backend.wake();
    backend.wake();
    auto waiter = std::async(std::launch::async, [&] { return backend.wait(1s); });
    QCOMPARE(waiter.wait_for(500ms), std::future_status::ready);
    const auto result = waiter.get();
    QVERIFY(result.changes.isEmpty());
    QVERIFY(!result.capacity_changed);
    auto next = std::async(std::launch::async, [&] { return backend.wait(100ms); });
    QCOMPARE(next.wait_for(20ms), std::future_status::timeout);
    next.get();
}

void Filesystem_browser_backend_tests::blocked_wait_can_be_woken()
{
    detail::Direct_native_backend backend;
    std::promise<void> entered;
    auto waiter = std::async(std::launch::async, [&] {
        entered.set_value();
        return backend.wait(std::chrono::milliseconds::max());
    });
    entered.get_future().wait();
    QCOMPARE(waiter.wait_for(20ms), std::future_status::timeout);
    backend.wake();
    QCOMPARE(waiter.wait_for(1s), std::future_status::ready);
    const auto result = waiter.get();
    QVERIFY(result.changes.isEmpty());
    QVERIFY(!result.capacity_changed);
}

void Filesystem_browser_backend_tests::timeout_does_not_invent_changes()
{
    detail::Direct_native_backend backend;
    auto waiter = std::async(std::launch::async, [&] { return backend.wait(50ms); });
    QCOMPARE(waiter.wait_for(1s), std::future_status::ready);
    const auto result = waiter.get();
    QVERIFY(result.changes.isEmpty());
    QVERIFY(!result.capacity_changed);
}

void Filesystem_browser_backend_tests::drain_shutdown_before_any_registration()
{
    auto shutdown = std::async(std::launch::async, [] {
        detail::Direct_native_drain drain;
    });
    QCOMPARE(shutdown.wait_for(1s), std::future_status::ready);
    shutdown.get();
}

void Filesystem_browser_backend_tests::drain_shutdown_after_refused_registration()
{
    auto shutdown = std::async(std::launch::async, [] {
        detail::Direct_native_drain drain;
        QString error;
        const bool armed = drain.arm(1, QStringLiteral("/documents"), error);
        drain.wake();
        const auto result = drain.wait(1s);
        drain.retire(1);
        return !armed && !error.isEmpty() && result.changes.isEmpty() &&
            !result.capacity_changed && drain.allocated_registrations() == 0;
    });
    QCOMPARE(shutdown.wait_for(2s), std::future_status::ready);
    QVERIFY(shutdown.get());
}

QTEST_GUILESS_MAIN(Filesystem_browser_backend_tests)
#include "vnm_filesystem_browser_backend_tests.moc"
