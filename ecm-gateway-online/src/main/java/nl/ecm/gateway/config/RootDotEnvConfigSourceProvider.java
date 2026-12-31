package nl.ecm.gateway.config;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;

import io.smallrye.config.DotEnvConfigSourceProvider;
import org.eclipse.microprofile.config.spi.ConfigSource;
import org.eclipse.microprofile.config.spi.ConfigSourceProvider;

/**
 * Loads the repository-root {@code ../.env} file during multi-module Maven {@code quarkus:dev}
 * sessions where Quarkus runs with module directory {@code ecm-gateway-online/} as working
 * directory instead of the reactor root. Delegates to SmallRye Config's native
 * {@link DotEnvConfigSourceProvider} so {@code _DEV_*} profile scoping works identically and
 * {@code %test} runs remain isolated.
 */
public class RootDotEnvConfigSourceProvider implements ConfigSourceProvider {

    @Override
    public Iterable<ConfigSource> getConfigSources(ClassLoader forClassLoader) {
        if (Files.isRegularFile(Path.of(".env"))) {
            return Collections.emptyList();
        }
        Path parentEnv = Path.of("..", ".env").toAbsolutePath().normalize();
        if (!Files.isRegularFile(parentEnv)) {
            return Collections.emptyList();
        }
        return DotEnvConfigSourceProvider.dotEnvSources(parentEnv.toUri().toString(), forClassLoader);
    }
}
