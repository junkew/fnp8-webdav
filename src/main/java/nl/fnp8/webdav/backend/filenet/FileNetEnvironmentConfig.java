package nl.fnp8.webdav.backend.filenet;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Properties;

/**
 * Multi-environment FileNet P8 5.7 profile loader supporting Z1, O1, T1, A1, C1, P1, T2, A2, P2.
 *
 * <p>Automatically normalizes ACCE URLs ({@code /acce/}) to {@code /wsi/FNCEWS40MTOM/} and enforces
 * {@code readOnly=true} by default on production environments ({@code P1}, {@code P2}).
 */
public record FileNetEnvironmentConfig(
        String environment,
        String tier,
        boolean readOnly,
        String uri,
        String username,
        String password,
        String stanza,
        String objectStoreName,
        String jaasConfigPath,
        boolean disableSslVerification
) {

    public static final String DEFAULT_STANZA = "FileNetP8WSI";
    public static final String DEFAULT_WSI_PATH = "/wsi/FNCEWS40MTOM/";
    public static final String DEFAULT_JAAS_CONFIG = Path.of(
            System.getProperty("user.home", "."), "Downloads", "JavaCEWSclient", "jaas.conf.WSI"
    ).toString();
    public static final String FALLBACK_WORKSPACE_PROPERTIES = Path.of(
            System.getProperty("user.home", "."), "eclipse-workspace", "FNP8Util", "filenet.properties"
    ).toString();

    public static FileNetEnvironmentConfig load(String requestedEnv, String explicitConfigFile) {
        Properties props = loadProperties(explicitConfigFile);
        String envName = firstNonBlank(
                requestedEnv,
                System.getProperty("fn.env"),
                System.getenv("FN_ENV"),
                props.getProperty("fn.env"),
                "T1"
        ).trim().toUpperCase(Locale.ROOT);

        String tier = resolve("tier", "TIER", envName, props, inferTier(envName));
        boolean prod = "prod".equalsIgnoreCase(tier) || "production".equalsIgnoreCase(tier);
        boolean readOnly = resolveBoolean("readOnly", "READ_ONLY", envName, props, prod);
        String uri = normalizeWsiUri(resolve("uri", "URI", envName, props, null));
        String username = resolve("username", "USER", envName, props, null);
        String password = resolveRaw("password", "PASS", envName, props, null);
        String stanza = resolve("stanza", "STANZA", envName, props, DEFAULT_STANZA);
        String osName = resolve("objectStore", "OS", envName, props, "OS1");
        String jaas = resolve("jaasConfig", "JAAS_CONFIG", envName, props, defaultJaasIfPresent());
        boolean disableSsl = resolveBoolean("disableSslVerification", "DISABLE_SSL_VERIFICATION", envName, props, false);

        return new FileNetEnvironmentConfig(
                envName, tier, readOnly, uri, username, password, stanza, osName, jaas, disableSsl
        );
    }

    public static String normalizeWsiUri(String rawUri) {
        if (isBlank(rawUri)) {
            return rawUri;
        }
        String trimmed = rawUri.trim();
        try {
            URI parsed = URI.create(trimmed);
            if (parsed.getScheme() == null || parsed.getAuthority() == null) {
                return trimmed;
            }
            String path = parsed.getPath();
            if (path == null || path.isEmpty() || "/".equals(path)
                    || "/acce".equalsIgnoreCase(path) || "/acce/".equalsIgnoreCase(path)) {
                return parsed.getScheme() + "://" + parsed.getAuthority() + DEFAULT_WSI_PATH;
            }
            return trimmed;
        } catch (IllegalArgumentException e) {
            return trimmed;
        }
    }

    public void validateForConnection(boolean requireServiceCredentials) {
        if (isBlank(uri)) {
            throw new IllegalStateException("Missing FileNet URI for environment [" + environment + "]");
        }
        if (requireServiceCredentials && (isBlank(username) || password == null)) {
            throw new IllegalStateException("Missing FileNet service credentials for environment [" + environment + "]");
        }
    }

    @Override
    public String toString() {
        return "FileNetEnvironmentConfig[env=" + environment
                + ", tier=" + tier
                + ", readOnly=" + readOnly
                + ", uri=" + uri
                + ", os=" + objectStoreName
                + ", disableSsl=" + disableSslVerification + "]";
    }

    private static Properties loadProperties(String explicitFile) {
        Properties props = new Properties();
        Path path = resolveConfigPath(explicitFile);
        if (path == null || !Files.isRegularFile(path)) {
            return props;
        }
        try (InputStream in = Files.newInputStream(path)) {
            props.load(in);
            return props;
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read FileNet properties file: " + path, e);
        }
    }

    private static Path resolveConfigPath(String explicitFile) {
        if (!isBlank(explicitFile)) {
            return Path.of(explicitFile.trim());
        }
        Path local = Path.of("filenet.properties");
        if (Files.isRegularFile(local)) {
            return local;
        }
        Path sibling = Path.of(FALLBACK_WORKSPACE_PROPERTIES);
        if (Files.isRegularFile(sibling)) {
            return sibling;
        }
        return null;
    }

    private static String inferTier(String envName) {
        if (envName.startsWith("P")) {
            return "prod";
        }
        if (envName.startsWith("C")) {
            return "proc";
        }
        return "non-prod";
    }

    private static String defaultJaasIfPresent() {
        return Files.isRegularFile(Path.of(DEFAULT_JAAS_CONFIG)) ? DEFAULT_JAAS_CONFIG : null;
    }

    private static String resolve(String key, String envSuffix, String envName, Properties props, String fallback) {
        String sys = System.getProperty("fn." + key);
        if (!isBlank(sys)) {
            return sys.trim();
        }
        String scopedEnv = System.getenv("FN_" + envName + "_" + envSuffix);
        if (!isBlank(scopedEnv)) {
            return scopedEnv.trim();
        }
        String scopedProp = getEnvScopedProperty(props, envName, key);
        if (!isBlank(scopedProp)) {
            return scopedProp.trim();
        }
        String shared = props.getProperty("fn." + key);
        if (!isBlank(shared)) {
            return shared.trim();
        }
        String genericEnv = System.getenv("FN_" + envSuffix);
        if (!isBlank(genericEnv)) {
            return genericEnv.trim();
        }
        return fallback;
    }

    private static String resolveRaw(String key, String envSuffix, String envName, Properties props, String fallback) {
        String sys = System.getProperty("fn." + key);
        if (sys != null && !sys.isEmpty()) {
            return sys;
        }
        String scopedEnv = System.getenv("FN_" + envName + "_" + envSuffix);
        if (scopedEnv != null && !scopedEnv.isEmpty()) {
            return scopedEnv;
        }
        String scopedProp = getEnvScopedProperty(props, envName, key);
        if (scopedProp != null && !scopedProp.isEmpty()) {
            return scopedProp;
        }
        String shared = props.getProperty("fn." + key);
        if (shared != null && !shared.isEmpty()) {
            return shared;
        }
        String genericEnv = System.getenv("FN_" + envSuffix);
        if (genericEnv != null && !genericEnv.isEmpty()) {
            return genericEnv;
        }
        return fallback;
    }

    private static String getEnvScopedProperty(Properties props, String envName, String key) {
        String exact = props.getProperty("env." + envName + "." + key);
        if (exact != null) {
            return exact;
        }
        String target = ("env." + envName + "." + key).toLowerCase(Locale.ROOT);
        for (String name : props.stringPropertyNames()) {
            if (name.toLowerCase(Locale.ROOT).equals(target)) {
                return props.getProperty(name);
            }
        }
        return null;
    }

    private static boolean resolveBoolean(String key, String envSuffix, String envName, Properties props, boolean def) {
        String v = resolve(key, envSuffix, envName, props, null);
        if (isBlank(v)) {
            return def;
        }
        return switch (v.toLowerCase(Locale.ROOT)) {
            case "true", "1", "yes", "y" -> true;
            case "false", "0", "no", "n" -> false;
            default -> def;
        };
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (!isBlank(v)) {
                return v;
            }
        }
        return "";
    }

    private static boolean isBlank(String v) {
        return v == null || v.isBlank();
    }
}
