package nl.fnp8.webdav.wopi;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import io.vertx.core.http.Cookie;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

/**
 * Pluggable identity and RBAC resolver for the WOPI launcher and token minting endpoints.
 *
 * <p>Resolution priority:
 * <ol>
 *   <li>Active Keycloak OIDC browser session cookie ({@code FNP8_WOPI_SID}) verified via {@link WopiOidcService}</li>
 *   <li>{@code Authorization: Bearer <jwt>} header (verified against Keycloak JWKS when OIDC is configured)</li>
 *   <li>Local {@code dev-users} personas ({@code elwin}, {@code collega}, {@code lezer}) in {@code dev-users} / {@code hybrid} mode</li>
 * </ol>
 */
@ApplicationScoped
public class WopiIdentityResolver {

    private static final Map<String, DevPersona> DEV_PERSONAS = new LinkedHashMap<>();

    static {
        DEV_PERSONAS.put("elwin", new DevPersona(
                "elwin",
                "Elwin (Editor)",
                Set.of("fnp8-editor", "fnp8-reader"),
                Set.of("CN=FN_Editors,OU=Groups,O=ISVD", "CN=Zaakbehandelaars,OU=Groups,O=ISVD")
        ));
        DEV_PERSONAS.put("collega", new DevPersona(
                "collega",
                "Collega (Editor)",
                Set.of("fnp8-editor", "fnp8-reader"),
                Set.of("CN=FN_Editors,OU=Groups,O=ISVD")
        ));
        DEV_PERSONAS.put("lezer", new DevPersona(
                "lezer",
                "Lezer (Alleen-lezen)",
                Set.of("fnp8-reader"),
                Set.of("CN=FN_Readers,OU=Groups,O=ISVD")
        ));
    }

    @Inject
    WopiConfig config;

    @Inject
    WopiOidcService oidcService;

    public Map<String, DevPersona> devPersonas() {
        return DEV_PERSONAS;
    }

    public Optional<WopiOidcService.OidcSession> resolveOidcSession(RoutingContext ctx) {
        Cookie cookie = ctx.request().getCookie(WopiOidcService.SESSION_COOKIE);
        if (cookie == null || cookie.getValue() == null || cookie.getValue().isBlank()) {
            return Optional.empty();
        }
        return oidcService.findSession(cookie.getValue());
    }

    public Optional<WopiPrincipal> resolve(RoutingContext ctx) {
        String mode = config.authMode() == null ? "dev-users" : config.authMode().trim().toLowerCase(Locale.ROOT);

        // 1. Explicit dev-user override in hybrid/dev-users mode when user explicitly clicks a dev persona link (?user=...)
        String explicitDevUser = ctx.request().getParam("user");
        boolean hasExplicitDevUser = explicitDevUser != null && !explicitDevUser.isBlank()
                && DEV_PERSONAS.containsKey(explicitDevUser.trim().toLowerCase(Locale.ROOT))
                && !"oidc".equals(mode) && !"oidc-bearer".equals(mode);

        // 2. Active Keycloak OIDC session cookie (preferred unless explicit dev-persona switch was clicked in hybrid mode)
        if (!hasExplicitDevUser) {
            Optional<WopiOidcService.OidcSession> oidcSession = resolveOidcSession(ctx);
            if (oidcSession.isPresent()) {
                return Optional.of(oidcSession.get().principal());
            }
        }

        // 3. Authorization: Bearer <jwt>
        String authHeader = ctx.request().getHeader("Authorization");
        if (authHeader != null && authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String jwt = authHeader.substring(7).trim();
            Optional<WopiPrincipal> fromJwt = oidcService.isConfigured()
                    ? oidcService.verifyBearerToken(jwt)
                    : parseUnsignedTestJwt(jwt);
            if (fromJwt.isPresent() || "oidc".equals(mode) || "oidc-bearer".equals(mode)) {
                return fromJwt;
            }
        }

        if ("oidc".equals(mode) || "oidc-bearer".equals(mode)) {
            return Optional.empty();
        }

        // 4. dev-users / hybrid fallback
        String requestedUser = explicitDevUser;
        if (requestedUser == null || requestedUser.isBlank()) {
            requestedUser = ctx.request().getHeader("X-Wopi-Dev-User");
        }
        String key = (requestedUser == null || requestedUser.isBlank())
                ? "elwin"
                : requestedUser.trim().toLowerCase(Locale.ROOT);

        DevPersona persona = DEV_PERSONAS.getOrDefault(key, DEV_PERSONAS.get("elwin"));
        boolean canWrite = hasAnyRoleOrGroup(persona.roles(), persona.groups(), config.editorRoles());
        return Optional.of(new WopiPrincipal(
                persona.userId(),
                persona.displayName(),
                persona.roles(),
                persona.groups(),
                canWrite,
                "dev-users"
        ));
    }

    /**
     * Offline test-only fallback for unsigned JWTs when {@code wopi.oidc-issuer} is not configured.
     */
    private Optional<WopiPrincipal> parseUnsignedTestJwt(String jwt) {
        String[] parts = jwt.split("\\.");
        if (parts.length < 2) {
            return Optional.empty();
        }
        try {
            String json = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
            JsonObject claims = new JsonObject(json);
            long expSeconds = claims.getLong("exp", 0L);
            if (expSeconds > 0 && expSeconds * 1000L <= System.currentTimeMillis()) {
                return Optional.empty();
            }
            return Optional.of(oidcService.buildPrincipal(claims, new JsonObject()));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private static boolean hasAnyRoleOrGroup(Set<String> roles, Set<String> groups, java.util.List<String> allowed) {
        if (allowed == null || allowed.isEmpty()) {
            return false;
        }
        for (String target : allowed) {
            String normalized = target.trim().toLowerCase(Locale.ROOT);
            for (String r : roles) {
                if (r.trim().toLowerCase(Locale.ROOT).equals(normalized)) {
                    return true;
                }
            }
            for (String g : groups) {
                String gl = g.trim().toLowerCase(Locale.ROOT);
                if (gl.equals(normalized) || gl.equals("/" + normalized) || gl.startsWith("cn=" + normalized + ",")) {
                    return true;
                }
            }
        }
        return false;
    }

    public record DevPersona(String userId, String displayName, Set<String> roles, Set<String> groups) {
    }
}
