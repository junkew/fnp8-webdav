package nl.ecm.gateway.core.service;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;

/**
 * Shared Java 21 Virtual Thread executor used by both WebDAV and WOPI routers to isolate
 * blocking ECM backend calls (FileNet SOAP, OpenText REST, Filesystem I/O) from the Vert.x event loop.
 */
@ApplicationScoped
public class VirtualThreadExecutor {

    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();

    public void execute(Runnable task) {
        executor.execute(task);
    }

    @PreDestroy
    void shutdown() {
        executor.shutdown();
    }
}
