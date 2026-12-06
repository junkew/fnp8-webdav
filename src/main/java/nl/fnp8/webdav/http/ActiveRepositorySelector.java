package nl.fnp8.webdav.http;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.backend.filenet.FileNetDavRepository;
import nl.fnp8.webdav.backend.memory.InMemoryDavRepository;
import nl.fnp8.webdav.config.WebDavConfig;
import nl.fnp8.webdav.spi.DavRepository;

/**
 * Resolves the active {@link DavRepository} backend from {@code webdav.backend} ({@code memory} or {@code filenet}).
 */
@ApplicationScoped
public class ActiveRepositorySelector {

    @Inject
    WebDavConfig config;

    @Inject
    InMemoryDavRepository inMemoryRepository;

    @Inject
    FileNetDavRepository fileNetRepository;

    public DavRepository active() {
        String backend = config.backend() == null ? "memory" : config.backend().trim().toLowerCase();
        return switch (backend) {
            case "memory", "in-memory" -> inMemoryRepository;
            case "filenet", "p8" -> fileNetRepository;
            default -> throw new IllegalStateException(
                    "Unsupported webdav.backend='" + config.backend() + "'. Expected 'memory' or 'filenet'."
            );
        };
    }
}
