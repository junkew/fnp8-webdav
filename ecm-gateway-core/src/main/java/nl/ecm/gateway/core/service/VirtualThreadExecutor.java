package nl.ecm.gateway.core.service;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Shared Java 21 Virtual Thread executor with a configurable {@link Semaphore} bulkhead and
 * graceful shutdown draining.
 *
 * <p>Isolates blocking ECM backend calls (IBM FileNet CPE SOAP, OpenText REST, PostgreSQL,
 * Filesystem I/O) from the Vert.x event loop while preventing unbounded request bursts from
 * overwhelming downstream ECM servers during traffic spikes.
 */
@ApplicationScoped
public class VirtualThreadExecutor {

    private static final Logger LOG = LoggerFactory.getLogger(VirtualThreadExecutor.class);

    @Inject
    GatewayConfig config;

    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private final AtomicInteger activeTasks = new AtomicInteger(0);
    private final AtomicLong rejectedTasks = new AtomicLong(0);

    private volatile Semaphore bulkhead;
    private volatile int maxPermits = 128;
    private volatile long acquireTimeoutMs = 5000L;
    private volatile int shutdownDrainSeconds = 15;

    @PostConstruct
    void init() {
        int max = (config != null && config.concurrency() != null)
                ? config.concurrency().maxConcurrentBackendCalls()
                : 128;
        long timeout = (config != null && config.concurrency() != null)
                ? Math.max(50L, config.concurrency().acquireTimeoutMs())
                : 5000L;
        int drain = (config != null && config.concurrency() != null)
                ? Math.max(1, config.concurrency().shutdownDrainSeconds())
                : 15;
        configureBulkhead(max, timeout, drain);
    }

    public void configureBulkhead(int maxConcurrent, long acquireTimeoutMillis, int drainSeconds) {
        this.maxPermits = maxConcurrent;
        this.acquireTimeoutMs = Math.max(10L, acquireTimeoutMillis);
        this.shutdownDrainSeconds = Math.max(1, drainSeconds);
        this.bulkhead = maxConcurrent > 0 ? new Semaphore(maxConcurrent, true) : null;
    }

    public void execute(Runnable task) {
        execute(task, null);
    }

    /**
     * Submits {@code task} onto a virtual thread, enforcing the backend concurrency bulkhead inside
     * the virtual thread (never blocking the caller's Vert.x event loop). If no permit becomes
     * available within {@code acquireTimeoutMs}, {@code onRejected} is invoked instead.
     */
    public void execute(Runnable task, Runnable onRejected) {
        executor.execute(() -> {
            Semaphore sem = this.bulkhead;
            boolean acquired = false;
            if (sem != null) {
                try {
                    acquired = sem.tryAcquire(acquireTimeoutMs, TimeUnit.MILLISECONDS);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
                if (!acquired) {
                    long totalRejected = rejectedTasks.incrementAndGet();
                    LOG.warn("Backend concurrency bulkhead saturated (max={}, active={}, rejectedTotal={})",
                            maxPermits, activeTasks.get(), totalRejected);
                    if (onRejected != null) {
                        onRejected.run();
                    }
                    return;
                }
            }
            activeTasks.incrementAndGet();
            try {
                task.run();
            } finally {
                activeTasks.decrementAndGet();
                if (acquired) {
                    sem.release();
                }
            }
        });
    }

    public int activeCount() {
        return activeTasks.get();
    }

    public long rejectedCount() {
        return rejectedTasks.get();
    }

    public int maxConcurrentPermits() {
        return maxPermits;
    }

    public boolean isSaturated() {
        Semaphore sem = this.bulkhead;
        return sem != null && sem.availablePermits() == 0;
    }

    @PreDestroy
    void shutdown() {
        executor.shutdown();
        try {
            if (!executor.awaitTermination(shutdownDrainSeconds, TimeUnit.SECONDS)) {
                LOG.warn("VirtualThreadExecutor did not drain within {}s ({} active); forcing shutdown",
                        shutdownDrainSeconds, activeTasks.get());
                executor.shutdownNow();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            executor.shutdownNow();
        }
    }
}
