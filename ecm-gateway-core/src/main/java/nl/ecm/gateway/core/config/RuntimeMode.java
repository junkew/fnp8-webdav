package nl.ecm.gateway.core.config;

import java.util.Locale;
import java.util.function.Supplier;

/**
 * Framework-agnostic runtime execution mode replacing direct {@code io.quarkus.runtime.LaunchMode}
 * references across core domain, FileNet backend, and protocol layers.
 *
 * <p>Quarkus (or Spring Boot) registers its native mode provider at startup via
 * {@link #registerProvider(Supplier)}. When no provider is registered, falls back to standard
 * system/profile properties ({@code quarkus.profile}, {@code spring.profiles.active}).
 */
public enum RuntimeMode {
    PRODUCTION,
    DEVELOPMENT,
    TEST;

    private static volatile Supplier<RuntimeMode> provider;

    public boolean isProduction() {
        return this == PRODUCTION;
    }

    public boolean isDevelopment() {
        return this == DEVELOPMENT;
    }

    public boolean isTest() {
        return this == TEST;
    }

    public static void registerProvider(Supplier<RuntimeMode> modeProvider) {
        provider = modeProvider;
    }

    public static RuntimeMode current() {
        Supplier<RuntimeMode> active = provider;
        if (active != null) {
            RuntimeMode mode = active.get();
            if (mode != null) {
                return mode;
            }
        }
        String profile = firstNonBlank(
                System.getProperty("quarkus.profile"),
                System.getProperty("spring.profiles.active"),
                System.getenv("SPRING_PROFILES_ACTIVE")
        );
        if (profile != null) {
            String lower = profile.toLowerCase(Locale.ROOT);
            if (lower.contains("test")) {
                return TEST;
            }
            if (lower.contains("dev") || lower.contains("local")) {
                return DEVELOPMENT;
            }
            if (lower.contains("prod")) {
                return PRODUCTION;
            }
        }
        // Fail-safe default: treat unconfigured/unknown runtime environments as PRODUCTION
        // so security guards are never silently disabled.
        return PRODUCTION;
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v.trim();
            }
        }
        return null;
    }
}
