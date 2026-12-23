package nl.ecm.gateway.core.service;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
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
 * Shared Java 21 Virtual Thread executor with a configurable {@link Semaphore} bulkhead, bounded
 * wait-queue fast-fail gate (preventing unbounded virtual-thread pileup under sustained bursts),
 * and graceful shutdown draining.
 */
@ApplicationScoped
public class VirtualThreadExecutor {

    private static final Logger LOG = LoggerFactory.getLogger(VirtualThreadExecutor.class);

    @Inject
    GatewayConfig config;

    private final ExecutorService executor = Executors.newThreadPerTaskExecutor(
            Thread.ofVirtual().name("ecm-vt-", 0).factory()
    );
    private final AtomicInteger activeTasks = new AtomicInteger(0);
    private final AtomicInteger waitingTasks = new AtomicInteger(0);
    private final AtomicLong rejectedTasks = new AtomicLong(0);

    private volatile Semaphore bulkhead;
    private volatile int maxPermits = 128;
    private volatile int maxQueuedTasks = 512;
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
        this.maxQueuedTasks = maxConcurrent > 0 ? Math.max(64, maxConcurrent * 4) : Integer.MAX_VALUE;
        this.acquireTimeoutMs = Math.max(10L, acquireTimeoutMillis);
        this.shutdownDrainSeconds = Math.max(1, drainSeconds);
        this.bulkhead = maxConcurrent > 0 ? new Semaphore(maxConcurrent, true) : null;
    }

    public void execute(Runnable task) {
        execute(task, null);
    }

    /**
     * Submits {@code task} onto a named virtual thread, enforcing both a bounded waiting queue
     * (fast-failing before spawning threads under flood) and the concurrency bulkhead.
     */
    public void execute(Runnable task, Runnable onRejected) {
        Semaphore sem = this.bulkhead;
        if (sem != null) {
            int queued = waitingTasks.incrementAndGet();
            if (queued > maxQueuedTasks) {
                waitingTasks.decrementAndGet();
                reject(onRejected, "wait-queue saturated");
                return;
            }
        }
        try {
            executor.execute(() -> {
                boolean acquired = false;
                if (sem != null) {
                    try {
                        acquired = sem.tryAcquire(acquireTimeoutMs, TimeUnit.MILLISECONDS);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                    } finally {
                        waitingTasks.decrementAndGet();
                    }
                    if (!acquired) {
                        reject(onRejected, "acquire timeout");
                        return;
                    }
                }
                activeTasks.incrementAndGet();
                try {
                    task.run();
                } catch (Throwable t) {
                    LOG.error("Uncaught error in VirtualThreadExecutor task", t);
                } finally {
                    activeTasks.decrementAndGet();
                    if (acquired) {
                        sem.release();
                    }
                }
            });
        } catch (RejectedExecutionException rex) {
            if (sem != null) {
                waitingTasks.decrementAndGet();
            }
            reject(onRejected, "executor shutting down");
        }
    }

    private void reject(Runnable onRejected, String reason) {
        long totalRejected = rejectedTasks.incrementAndGet();
        LOG.warn("Backend concurrency bulkhead rejected task (reason={}, max={}, active={}, waiting={}, rejectedTotal={})",
                reason, maxPermits, activeTasks.get(), waitingTasks.get(), totalRejected);
        if (onRejected != null) {
            onRejected.run();
        }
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
