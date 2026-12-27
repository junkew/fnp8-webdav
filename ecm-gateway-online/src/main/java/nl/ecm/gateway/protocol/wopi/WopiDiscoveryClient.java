package nl.ecm.gateway.protocol.wopi;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.StringReader;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.WopiConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

/**
 * Fetches and caches Collabora Online's {@code /hosting/discovery} XML (action URLs and RSA
 * {@code <proof-key>} values) using a {@link ReentrantLock} + negative-cache backoff so Collabora
 * outages never pin Java 21 virtual-thread carriers or serialize traffic.
 */
@ApplicationScoped
public class WopiDiscoveryClient {

    private static final Logger LOG = LoggerFactory.getLogger(WopiDiscoveryClient.class);
    private static final Duration CACHE_TTL = Duration.ofMinutes(5);
    private static final Duration FAILURE_BACKOFF = Duration.ofSeconds(20);
    private static final long DOTNET_EPOCH_OFFSET_TICKS = 621_355_968_000_000_000L;
    private static final long MAX_PROOF_SKEW_MILLIS = Duration.ofMinutes(20).toMillis();

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .build();
    private final ReentrantLock refreshLock = new ReentrantLock();

    @Inject
    WopiConfig config;

    private volatile Map<String, String> actionUrlsByExt = Map.of();
    private volatile PublicKey currentProofKey;
    private volatile PublicKey oldProofKey;
    private volatile Instant lastFetchedAt = Instant.EPOCH;
    private volatile Instant lastFailedAt = Instant.EPOCH;

    public String resolveEditorUrlSrc(String fileName) {
        String ext = extractExtension(fileName);
        refreshIfStale();
        String discovered = actionUrlsByExt.get(ext);
        if (discovered != null && !discovered.isBlank()) {
            return rewritePublicBase(discovered);
        }
        return stripTrailingSlash(config.collaboraUrl()) + "/browser/dist/cool.html?";
    }

    public boolean isCollaboraReachable() {
        refreshIfStale();
        return !actionUrlsByExt.isEmpty();
    }

    public boolean hasProofKey() {
        refreshIfStale();
        return currentProofKey != null || oldProofKey != null;
    }

    /**
     * Allows unit tests to register a deterministic RSA proof key without a live Collabora server.
     */
    public void setProofKeysForTest(PublicKey current, PublicKey old) {
        this.currentProofKey = current;
        this.oldProofKey = old;
    }

    /**
     * Verifies MS-WOPI §3.3.5.1.1 cryptographic proof headers ({@code X-WOPI-Proof},
     * {@code X-WOPI-ProofOld}, {@code X-WOPI-TimeStamp}) against Collabora's published RSA proof keys.
     */
    public boolean verifyWopiProof(
            String accessToken,
            String fullRequestUrl,
            String timestampHeader,
            String proofHeader,
            String proofOldHeader
    ) {
        if (accessToken == null || accessToken.isBlank()
                || fullRequestUrl == null || fullRequestUrl.isBlank()
                || timestampHeader == null || timestampHeader.isBlank()
                || (proofHeader == null || proofHeader.isBlank())) {
            return false;
        }
        long ticks;
        try {
            ticks = Long.parseLong(timestampHeader.trim());
        } catch (NumberFormatException e) {
            return false;
        }
        long proofEpochMillis = (ticks - DOTNET_EPOCH_OFFSET_TICKS) / 10_000L;
        if (Math.abs(System.currentTimeMillis() - proofEpochMillis) > MAX_PROOF_SKEW_MILLIS) {
            LOG.warn("Rejected WOPI proof with stale timestamp (skew > 20m)");
            return false;
        }

        refreshIfStale();
        PublicKey curr = currentProofKey;
        PublicKey old = oldProofKey;
        if (curr == null && old == null) {
            return false;
        }

        try {
            byte[] expectedProofBytes = buildExpectedProofBytes(accessToken, fullRequestUrl, ticks);
            if (curr != null && verifySignature(curr, expectedProofBytes, proofHeader)) {
                return true;
            }
            if (old != null && verifySignature(old, expectedProofBytes, proofHeader)) {
                return true;
            }
            if (curr != null && proofOldHeader != null && !proofOldHeader.isBlank()
                    && verifySignature(curr, expectedProofBytes, proofOldHeader)) {
                return true;
            }
            return false;
        } catch (Exception e) {
            LOG.warn("WOPI proof verification error: {}", e.getMessage());
            return false;
        }
    }

    static byte[] buildExpectedProofBytes(String accessToken, String fullRequestUrl, long ticks) throws Exception {
        byte[] tokenBytes = accessToken.getBytes(StandardCharsets.UTF_8);
        byte[] urlBytes = fullRequestUrl.toUpperCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream bos = new ByteArrayOutputStream(tokenBytes.length + urlBytes.length + 24);
        DataOutputStream dos = new DataOutputStream(bos);
        dos.writeInt(tokenBytes.length);
        dos.write(tokenBytes);
        dos.writeInt(urlBytes.length);
        dos.write(urlBytes);
        dos.writeInt(8);
        dos.writeLong(ticks);
        dos.flush();
        return bos.toByteArray();
    }

    private static boolean verifySignature(PublicKey key, byte[] expectedBytes, String signatureB64) {
        try {
            byte[] sigBytes = Base64.getDecoder().decode(signatureB64.trim());
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initVerify(key);
            sig.update(expectedBytes);
            return sig.verify(sigBytes);
        } catch (Exception e) {
            return false;
        }
    }

    private void refreshIfStale() {
        Instant now = Instant.now();
        if (!actionUrlsByExt.isEmpty() && Duration.between(lastFetchedAt, now).compareTo(CACHE_TTL) < 0) {
            return;
        }
        if (Duration.between(lastFailedAt, now).compareTo(FAILURE_BACKOFF) < 0) {
            return;
        }
        refreshLock.lock();
        try {
            now = Instant.now();
            if (!actionUrlsByExt.isEmpty() && Duration.between(lastFetchedAt, now).compareTo(CACHE_TTL) < 0) {
                return;
            }
            if (Duration.between(lastFailedAt, now).compareTo(FAILURE_BACKOFF) < 0) {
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
                    DiscoveryPayload payload = parseDiscoveryXml(res.body());
                    if (!payload.actionUrls().isEmpty()) {
                        actionUrlsByExt = payload.actionUrls();
                        if (payload.currentProofKey() != null) {
                            currentProofKey = payload.currentProofKey();
                        }
                        if (payload.oldProofKey() != null) {
                            oldProofKey = payload.oldProofKey();
                        }
                        lastFetchedAt = now;
                        LOG.info("Loaded Collabora Online WOPI discovery ({} extensions, proofKey={}) from {}",
                                payload.actionUrls().size(), currentProofKey != null, discoveryUrl);
                        return;
                    }
                }
                lastFailedAt = now;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                lastFailedAt = now;
                LOG.debug("Collabora Online discovery interrupted at {}: {}", discoveryUrl, e.getMessage());
            } catch (Exception e) {
                lastFailedAt = now;
                LOG.debug("Collabora Online discovery unavailable at {}: {}", discoveryUrl, e.getMessage());
            }
        } finally {
            refreshLock.unlock();
        }
    }

    private DiscoveryPayload parseDiscoveryXml(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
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
            if ("edit".equals(name) || !map.containsKey(ext)) {
                map.put(ext, urlsrc);
            }
        }

        PublicKey currentKey = null;
        PublicKey oldKey = null;
        NodeList proofKeys = doc.getElementsByTagName("proof-key");
        if (proofKeys.getLength() > 0 && proofKeys.item(0) instanceof Element pk) {
            currentKey = parseRsaKey(pk.getAttribute("modulus"), pk.getAttribute("exponent"));
            oldKey = parseRsaKey(pk.getAttribute("oldmodulus"), pk.getAttribute("oldexponent"));
        }
        return new DiscoveryPayload(map, currentKey, oldKey);
    }

    private static PublicKey parseRsaKey(String modulusB64, String exponentB64) {
        if (modulusB64 == null || modulusB64.isBlank() || exponentB64 == null || exponentB64.isBlank()) {
            return null;
        }
        try {
            BigInteger mod = new BigInteger(1, Base64.getDecoder().decode(modulusB64.trim()));
            BigInteger exp = new BigInteger(1, Base64.getDecoder().decode(exponentB64.trim()));
            return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(mod, exp));
        } catch (Exception e) {
            LOG.warn("Failed parsing WOPI discovery proof-key RSA parameters: {}", e.getMessage());
            return null;
        }
    }

    @PreDestroy
    void closeClient() {
        http.close();
    }

    private String rewritePublicBase(String urlsrc) {
        String publicBase = stripTrailingSlash(config.collaboraUrl());
        try {
            URI discovered = URI.create(urlsrc);
            String pathAndQuery = discovered.getRawPath()
                    + (discovered.getRawQuery() != null ? "?" + discovered.getRawQuery() : "?");
            return publicBase + pathAndQuery;
        } catch (Exception e) {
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

    private record DiscoveryPayload(Map<String, String> actionUrls, PublicKey currentProofKey, PublicKey oldProofKey) {
    }
}
