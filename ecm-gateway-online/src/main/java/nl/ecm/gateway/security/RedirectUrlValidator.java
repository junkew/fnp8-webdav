package nl.ecm.gateway.security;

import java.net.URI;
import java.util.Locale;

import io.vertx.ext.web.RoutingContext;
import nl.ecm.gateway.core.domain.DavException;

/**
 * Centralized validation preventing URL fragment injection ({@code #...}), server-side and
 * client-side open redirects, cross-origin WebDAV {@code Destination} attacks, and browser CSRF.
 */
public final class RedirectUrlValidator {

    private RedirectUrlValidator() {
    }

    /**
     * Validates that {@code candidateUrl} is an absolute {@code http}/{@code https} URL with no
     * URL fragment ({@code #...}), no userinfo, no control characters, and exact origin match
     * (scheme + host + effective port) against {@code trustedOriginUrl}.
     */
    public static String requireTrustedExternalUrl(String candidateUrl, String trustedOriginUrl, String contextLabel) {
        URI candidate = parseStrictHttpUri(candidateUrl, contextLabel);
        URI trusted = parseStrictHttpUri(trustedOriginUrl, contextLabel + " trusted origin");

        if (!sameOrigin(candidate, trusted)) {
            throw DavException.badRequest(
                    "Blocked untrusted redirect/action URL for " + contextLabel + " (origin mismatch)"
            );
        }
        return candidateUrl.trim();
    }

    /**
     * Validates either a safe local path ({@code /...}, never {@code //evil.com}) or a URL matching
     * one of the provided trusted origins. Rejects URL fragments ({@code #...}) in all cases.
     */
    public static String requireSafeRedirect(String candidateUrl, String contextLabel, String... trustedOrigins) {
        if (candidateUrl == null || candidateUrl.isBlank()) {
            throw DavException.badRequest("Empty redirect URL for " + contextLabel);
        }
        String trimmed = candidateUrl.trim();
        rejectControlCharsAndFragments(trimmed, contextLabel);

        if (trimmed.startsWith("/")) {
            if (trimmed.startsWith("//") || trimmed.startsWith("/\\") || trimmed.contains("\\")) {
                throw DavException.badRequest("Blocked protocol-relative open redirect for " + contextLabel);
            }
            return trimmed;
        }

        URI candidate = parseStrictHttpUri(trimmed, contextLabel);
        for (String trustedOrigin : trustedOrigins) {
            if (trustedOrigin == null || trustedOrigin.isBlank()) {
                continue;
            }
            if (trustedOrigin.trim().startsWith("/")) {
                continue;
            }
            try {
                URI trusted = parseStrictHttpUri(trustedOrigin, contextLabel + " trusted origin");
                if (sameOrigin(candidate, trusted)) {
                    return trimmed;
                }
            } catch (DavException ignore) {
            }
        }
        throw DavException.badRequest("Blocked open redirect for " + contextLabel + " to untrusted origin");
    }

    /**
     * Validates an OAuth 2.0 / OIDC configured redirect URI per RFC 6749 §3.1.2 (must be {@code http(s)}
     * with no URL fragment {@code #...}).
     */
    public static void validateOidcRedirectConfigUri(String uriString, String configName) {
        parseStrictHttpUri(uriString, configName);
    }

    /**
     * Returns {@code true} if the URL string contains an unencoded URL fragment ({@code #}) or null byte.
     */
    public static boolean containsFragmentOrNull(String raw) {
        if (raw == null) {
            return false;
        }
        return raw.indexOf('#') >= 0 || raw.indexOf('\0') >= 0 || raw.toLowerCase(Locale.ROOT).contains("%00");
    }

    /**
     * Validates same-origin {@code Origin} / {@code Referer} headers on cookie-capable browser
     * state-changing {@code POST} endpoints to prevent Cross-Site Request Forgery (CSRF).
     */
    public static boolean isSameOriginBrowserRequest(RoutingContext ctx) {
        return isSameOriginBrowserRequest(ctx, false);
    }

    public static boolean isSameOriginBrowserRequest(RoutingContext ctx, boolean trustForwardedHeaders) {
        String hostHeader = resolveRequestAuthority(ctx);
        if (hostHeader == null || hostHeader.isBlank()) {
            return false;
        }
        String expectedAuthority = normalizeAuthority(
                hostHeader,
                TransportSecurityFilter.isSecureRequest(ctx, trustForwardedHeaders)
        );

        String origin = ctx.request().getHeader("Origin");
        if (origin != null && !origin.isBlank()) {
            if ("null".equalsIgnoreCase(origin.trim())) {
                return false;
            }
            return matchesHostAuthority(origin.trim(), expectedAuthority);
        }

        String referer = ctx.request().getHeader("Referer");
        if (referer != null && !referer.isBlank()) {
            return matchesHostAuthority(referer.trim(), expectedAuthority);
        }

        // If a browser session cookie is attached without Origin or Referer, reject as potential CSRF
        return ctx.request().getCookie("FNP8_WOPI_SID") == null;
    }

    public static String resolveRequestAuthority(RoutingContext ctx) {
        if (ctx.request().authority() != null) {
            String host = ctx.request().authority().host();
            int port = ctx.request().authority().port();
            if (host != null && !host.isBlank()) {
                return port > 0 ? host + ":" + port : host;
            }
        }
        return ctx.request().getHeader("Host");
    }

    /**
     * Extracts the scheme + host + effective port origin string (e.g. {@code http://localhost:9980})
     * for use in Content-Security-Policy directives.
     */
    public static String extractCspOrigin(String url) {
        if (url == null || url.isBlank()) {
            return "";
        }
        try {
            URI uri = URI.create(url.trim());
            if (uri.getScheme() == null || uri.getHost() == null) {
                return "";
            }
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            if (!"http".equals(scheme) && !"https".equals(scheme)) {
                return "";
            }
            int port = uri.getPort();
            return port > 0
                    ? scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT) + ":" + port
                    : scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    private static URI parseStrictHttpUri(String raw, String contextLabel) {
        if (raw == null || raw.isBlank()) {
            throw DavException.badRequest("Missing URL for " + contextLabel);
        }
        String trimmed = raw.trim();
        rejectControlCharsAndFragments(trimmed, contextLabel);
        if (trimmed.contains("\\")) {
            throw DavException.badRequest("Backslash not allowed in URL for " + contextLabel);
        }
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException e) {
            throw DavException.badRequest("Malformed URL for " + contextLabel);
        }
        if (uri.getRawFragment() != null) {
            throw DavException.badRequest("URL fragment (#...) is not allowed in " + contextLabel);
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            throw DavException.badRequest("Only http/https schemes are allowed for " + contextLabel);
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw DavException.badRequest("Missing host in URL for " + contextLabel);
        }
        if (uri.getRawUserInfo() != null) {
            throw DavException.badRequest("Userinfo is not allowed in URL for " + contextLabel);
        }
        return uri;
    }

    private static void rejectControlCharsAndFragments(String value, String contextLabel) {
        if (value.indexOf('#') >= 0) {
            throw DavException.badRequest("URL fragment (#...) is not allowed in " + contextLabel);
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw DavException.badRequest("Control character not allowed in URL for " + contextLabel);
            }
        }
    }

    private static boolean sameOrigin(URI a, URI b) {
        return a.getScheme().equalsIgnoreCase(b.getScheme())
                && a.getHost().equalsIgnoreCase(b.getHost())
                && effectivePort(a) == effectivePort(b);
    }

    private static int effectivePort(URI uri) {
        if (uri.getPort() > 0) {
            return uri.getPort();
        }
        return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }

    private static boolean matchesHostAuthority(String originOrReferer, String expectedAuthority) {
        try {
            URI uri = URI.create(originOrReferer);
            if (uri.getHost() == null || uri.getScheme() == null) {
                return false;
            }
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            if (!"http".equals(scheme) && !"https".equals(scheme)) {
                return false;
            }
            String actualAuthority = uri.getHost().toLowerCase(Locale.ROOT) + ":" + effectivePort(uri);
            return actualAuthority.equals(expectedAuthority);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static String normalizeAuthority(String hostHeader, boolean secure) {
        String trimmed = hostHeader.trim().toLowerCase(Locale.ROOT);
        int defaultPort = secure ? 443 : 80;
        if (trimmed.startsWith("[")) {
            int close = trimmed.indexOf(']');
            if (close > 0 && close + 1 < trimmed.length() && trimmed.charAt(close + 1) == ':') {
                return trimmed;
            }
            return trimmed + ":" + defaultPort;
        }
        int colon = trimmed.lastIndexOf(':');
        if (colon > 0) {
            return trimmed;
        }
        return trimmed + ":" + defaultPort;
    }
}
