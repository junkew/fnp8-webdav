package nl.fnp8.webdav.audit;

import java.util.Locale;

/**
 * Classifies WebDAV clients from their HTTP {@code User-Agent} into clean low-cardinality labels for Grafana Loki.
 */
public final class ClientDetector {

    private ClientDetector() {
    }

    public static String detect(String userAgent) {
        if (userAgent == null || userAgent.isBlank()) {
            return "unknown";
        }
        String ua = userAgent.toLowerCase(Locale.ROOT);
        if (ua.contains("microsoft-webdav-miniredir")) {
            return "Windows-MiniRedir";
        }
        if (ua.contains("microsoft office") || ua.contains("msfrontpage") || ua.contains("msoffice")) {
            return "MS-Office";
        }
        if (ua.contains("webdavfs") || ua.contains("darwin")) {
            return "macOS-Finder";
        }
        if (ua.contains("cyberduck") || ua.contains("mountain duck")) {
            return "Cyberduck";
        }
        if (ua.contains("rclone")) {
            return "rclone";
        }
        if (ua.contains("winscp")) {
            return "WinSCP";
        }
        if (ua.contains("litmus")) {
            return "litmus";
        }
        if (ua.contains("cadaver")) {
            return "cadaver";
        }
        if (ua.contains("curl")) {
            return "curl";
        }
        if (ua.contains("java-http-client")) {
            return "Java-HttpClient";
        }
        return "other";
    }
}
