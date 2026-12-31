package nl.ecm.gateway.observability;

import java.util.Locale;

/**
 * Classifies incoming WebDAV / WOPI HTTP clients from their {@code User-Agent} header for Loki filtering.
 */
public final class ClientDetector {

    private ClientDetector() {
    }

    public static String detect(String userAgent) {
        if (userAgent == null || userAgent.isBlank()) {
            return "Unknown";
        }
        String ua = userAgent.toLowerCase(Locale.ROOT);
        if (ua.contains("microsoft-webdav-miniredir")) {
            return "Windows-MiniRedir";
        }
        if (ua.contains("microsoft office") || ua.contains("ms-office") || ua.contains("msoffice")) {
            return "MS-Office";
        }
        if (ua.contains("webdavfs") || ua.contains("darwin")) {
            return "macOS-Finder";
        }
        if (ua.contains("davfs2")) {
            return "Linux-davfs2";
        }
        if (ua.contains("gvfs")) {
            return "Linux-GVFS";
        }
        if (ua.contains("kio") || ua.contains("dolphin")) {
            return "Linux-KDE";
        }
        if (ua.contains("rclone")) {
            return "rclone";
        }
        if (ua.contains("cadaver") || ua.contains("neon/")) {
            return "Linux-cadaver";
        }
        if (ua.contains("coolwsd") || ua.contains("collabora")) {
            return "WOPI-Collabora";
        }
        if (ua.contains("cyberduck")) {
            return "Cyberduck";
        }
        if (ua.contains("curl")) {
            return "curl";
        }
        if (ua.contains("java-http-client")) {
            return "Java-HttpClient";
        }
        if (ua.contains("mozilla") || ua.contains("chrome") || ua.contains("edg/")) {
            return "Browser";
        }
        return "Other";
    }
}
