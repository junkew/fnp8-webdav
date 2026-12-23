package nl.ecm.gateway.core.domain;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Immutable, NFC-normalized ECM resource path (always starts with '/', never ends with '/' except root "/").
 */
public final class DavPath implements Comparable<DavPath> {

    public static final DavPath ROOT = new DavPath("/");
    public static final int MAX_PATH_LENGTH = 1024;
    public static final int MAX_SEGMENTS = 32;

    private final String value;

    private DavPath(String value) {
        this.value = value;
    }

    public static DavPath of(String rawPath) {
        if (rawPath == null || rawPath.isBlank() || "/".equals(rawPath.trim())) {
            return ROOT;
        }
        for (int i = 0; i < rawPath.length(); i++) {
            char c = rawPath.charAt(i);
            if (c == '\0') {
                throw DavException.badRequest("Null byte is not allowed in path");
            }
            if (c < 0x20 || c == 0x7F) {
                throw DavException.badRequest("Control character is not allowed in path");
            }
        }
        String normalized = Normalizer.normalize(rawPath.trim(), Normalizer.Form.NFC).replace('\\', '/');
        if (!normalized.startsWith("/")) {
            normalized = "/" + normalized;
        }
        List<String> segments = new ArrayList<>();
        for (String seg : normalized.split("/")) {
            if (seg.isEmpty() || ".".equals(seg)) {
                continue;
            }
            if ("..".equals(seg)) {
                throw DavException.badRequest("Path traversal segment '..' is not allowed: " + rawPath);
            }
            segments.add(seg);
            if (segments.size() > MAX_SEGMENTS) {
                throw DavException.badRequest("Path exceeds maximum segment depth of " + MAX_SEGMENTS);
            }
        }
        if (segments.isEmpty()) {
            return ROOT;
        }
        String joined = "/" + String.join("/", segments);
        if (joined.length() > MAX_PATH_LENGTH) {
            throw DavException.badRequest("Path exceeds maximum length of " + MAX_PATH_LENGTH + " characters");
        }
        return new DavPath(joined);
    }

    public static DavPath fromEncodedUriPath(String encodedPath) {
        if (encodedPath == null || encodedPath.isBlank()) {
            return ROOT;
        }
        if (encodedPath.indexOf('#') >= 0) {
            throw DavException.badRequest("URL fragment (#...) is not allowed in path");
        }
        if (encodedPath.indexOf('\0') >= 0 || encodedPath.toLowerCase(Locale.ROOT).contains("%00")) {
            throw DavException.badRequest("Null byte is not allowed in path");
        }
        String withoutQuery = encodedPath.contains("?")
                ? encodedPath.substring(0, encodedPath.indexOf('?'))
                : encodedPath;
        String safe = withoutQuery.replace("+", "%2B");
        String decoded;
        try {
            decoded = URLDecoder.decode(safe, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw DavException.badRequest("Malformed URL-encoded path");
        }
        return of(decoded);
    }

    public String value() {
        return value;
    }

    public boolean isRoot() {
        return "/".equals(value);
    }

    public String name() {
        if (isRoot()) {
            return "";
        }
        int idx = value.lastIndexOf('/');
        return value.substring(idx + 1);
    }

    public DavPath parent() {
        if (isRoot()) {
            return ROOT;
        }
        int idx = value.lastIndexOf('/');
        return idx <= 0 ? ROOT : new DavPath(value.substring(0, idx));
    }

    public DavPath resolve(String childName) {
        if (childName == null || childName.isBlank()) {
            return this;
        }
        return isRoot() ? of("/" + childName) : of(value + "/" + childName);
    }

    public boolean isAncestorOf(DavPath other) {
        if (isRoot()) {
            return !other.isRoot();
        }
        return other.value.startsWith(value + "/");
    }

    public String toHref(boolean collection) {
        if (isRoot()) {
            return "/";
        }
        StringBuilder sb = new StringBuilder();
        for (String seg : value.substring(1).split("/")) {
            sb.append('/');
            sb.append(URLEncoder.encode(seg, StandardCharsets.UTF_8).replace("+", "%20"));
        }
        if (collection) {
            sb.append('/');
        }
        return sb.toString();
    }

    @Override
    public int compareTo(DavPath other) {
        return this.value.compareTo(other.value);
    }

    @Override
    public boolean equals(Object o) {
        return this == o || (o instanceof DavPath other && value.equals(other.value));
    }

    @Override
    public int hashCode() {
        return Objects.hash(value);
    }

    @Override
    public String toString() {
        return value;
    }
}
