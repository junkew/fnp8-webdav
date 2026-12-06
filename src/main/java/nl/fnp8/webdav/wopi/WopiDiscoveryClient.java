package nl.fnp8.webdav.wopi;

import java.io.StringReader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

/**
 * Fetches and caches Collabora Online's {@code /hosting/discovery} XML so the WOPI launcher
 * resolves the exact editor {@code urlsrc} for {@code .docx}, {@code .xlsx}, {@code .pptx}, {@code .odt}, {@code .pdf}, etc.
 */
@ApplicationScoped
public class WopiDiscoveryClient {

    private static final Logger LOG = Logger.getLogger(WopiDiscoveryClient.class);
    private static final Duration CACHE_TTL = Duration.ofMinutes(5);

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .build();

    @Inject
    WopiConfig config;

    private volatile Map<String, String> actionUrlsByExt = Map.of();
    private volatile Instant lastFetchedAt = Instant.EPOCH;

    public String resolveEditorUrlSrc(String fileName) {
        String ext = extractExtension(fileName);
        refreshIfStale();

        String discovered = actionUrlsByExt.get(ext);
        if (discovered != null && !discovered.isBlank()) {
            return rewritePublicBase(discovered);
        }
        // Standard Collabora Online fallback URL
        String base = stripTrailingSlash(config.collaboraUrl());
        return base + "/browser/dist/cool.html?";
    }

    public boolean isCollaboraReachable() {
        refreshIfStale();
        return !actionUrlsByExt.isEmpty();
    }

    private void refreshIfStale() {
        if (!actionUrlsByExt.isEmpty() && Duration.between(lastFetchedAt, Instant.now()).compareTo(CACHE_TTL) < 0) {
            return;
        }
        synchronized (this) {
            if (!actionUrlsByExt.isEmpty() && Duration.between(lastFetchedAt, Instant.now()).compareTo(CACHE_TTL) < 0) {
                return;
            }
            String discoveryUrl = stripTrailingSlash(config.collaboraInternalUrl()) + "/hosting/discovery";
            try {
                HttpRequest req = HttpRequest.newBuilder()
                        .uri(URI.create(discoveryUrl))
                        .timeout(Duration.ofSeconds(4))
                        .GET()
                        .build();
                HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
                if (res.statusCode() == 200 && res.body() != null && !res.body().isBlank()) {
                    Map<String, String> parsed = parseDiscoveryXml(res.body());
                    if (!parsed.isEmpty()) {
                        actionUrlsByExt = parsed;
                        lastFetchedAt = Instant.now();
                        LOG.infof("Loaded Collabora Online WOPI discovery (%d file extensions) from %s",
                                parsed.size(), discoveryUrl);
                    }
                }
            } catch (Exception e) {
                LOG.debugf("Collabora Online discovery unavailable at %s: %s", discoveryUrl, e.getMessage());
            }
        }
    }

    private Map<String, String> parseDiscoveryXml(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        Document doc = dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));

        Map<String, String> map = new ConcurrentHashMap<>();
        NodeList actions = doc.getElementsByTagName("action");
        for (int i = 0; i < actions.getLength(); i++) {
            Element el = (Element) actions.item(i);
            String ext = el.getAttribute("ext").toLowerCase(Locale.ROOT).trim();
            String name = el.getAttribute("name").toLowerCase(Locale.ROOT).trim();
            String urlsrc = el.getAttribute("urlsrc").trim();
            if (ext.isEmpty() || urlsrc.isEmpty()) {
                continue;
            }
            // Prefer "edit" action over "view"
            if ("edit".equals(name) || !map.containsKey(ext)) {
                map.put(ext, urlsrc);
            }
        }
        return map;
    }

    private String rewritePublicBase(String urlsrc) {
        String publicBase = stripTrailingSlash(config.collaboraUrl());
        try {
            URI discovered = URI.create(urlsrc);
            String pathAndQuery = discovered.getRawPath()
                    + (discovered.getRawQuery() != null ? "?" + discovered.getRawQuery() : "?");
            return publicBase + pathAndQuery;
        } catch (Exception e) {
            String internalBase = stripTrailingSlash(config.collaboraInternalUrl());
            if (!internalBase.equals(publicBase) && urlsrc.startsWith(internalBase)) {
                return publicBase + urlsrc.substring(internalBase.length());
            }
            return urlsrc;
        }
    }

    private static String extractExtension(String fileName) {
        if (fileName == null) {
            return "";
        }
        int dot = fileName.lastIndexOf('.');
        return dot >= 0 && dot < fileName.length() - 1
                ? fileName.substring(dot + 1).toLowerCase(Locale.ROOT)
                : "";
    }

    private static String stripTrailingSlash(String url) {
        return url != null && url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }
}
