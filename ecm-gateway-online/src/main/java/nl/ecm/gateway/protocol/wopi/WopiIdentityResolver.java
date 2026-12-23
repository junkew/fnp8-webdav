package nl.ecm.gateway.protocol.wopi;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import nl.ecm.gateway.core.config.RuntimeMode;
import io.vertx.core.http.Cookie;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.security.oidc.KeycloakOidcClient;
import nl.ecm.gateway.security.oidc.OidcSessionStore;

/**
 * Resolves the {@link GatewayPrincipal} and effective WOPI write permission for UI / token endpoints.
 *
 * <p>Cryptographically verifies Bearer JWTs via {@link KeycloakOidcClient} (zero unsigned JWT bypass)
 * and restricts local developer personas strictly to non-production launch modes.
 */
@ApplicationScoped
public class WopiIdentityResolver {

    private static final Map<String, DevPersona> DEV_PERSONAS = new LinkedHashMap<>();

    static {
        DEV_PERSONAS.put("elwin", new DevPersona(
                "elwin",
                "Elwin (Bewerker)",
                Set.of("fnp8-editor", "fnp8-reader"),
                Set.of("CN=FN_Editors,OU=Groups,O=ISVD", "CN=Zaakbehandelaars,OU=Groups,O=ISVD")
        ));
        DEV_PERSONAS.put("collega", new DevPersona(
                "collega",
                "Collega (Bewerker)",
                Set.of("fnp8-editor", "fnp8-reader"),
                Set.of("CN=FN_Editors,OU=Groups,O=ISVD")
        ));
        DEV_PERSONAS.put("lezer", new DevPersona(
                "lezer",
                "Lezer (Inzien)",
                Set.of("fnp8-reader"),
                Set.of("CN=FN_Readers,OU=Groups,O=ISVD")
        ));
        DEV_PERSONAS.put("zoeker", new DevPersona(
                "zoeker",
                "KCC Medewerker (Alleen Zien)",
                Set.of("fnp8-meta-viewer"),
                Set.of("CN=GRP_KCC_Frontoffice,OU=Groups,O=ISVD")
        ));
        DEV_PERSONAS.put("funcbeheer", new DevPersona(
                "funcbeheer",
                "Functioneel Beheerder (Alleen Mappen)",
                Set.of("fnp8-func-admin"),
                Set.of("CN=GRP_FunctioneelBeheer,OU=Groups,O=ISVD")
        ));
        DEV_PERSONAS.put("regisseur", new DevPersona(
                "regisseur",
                "Dossierregisseur",
                Set.of("fnp8-case-manager", "fnp8-editor", "fnp8-reader"),
                Set.of("CN=GRP_Dossierregie,OU=Groups,O=ISVD")
        ));
        DEV_PERSONAS.put("compliance", new DevPersona(
                "compliance",
                "Archief & Compliance Officer",
                Set.of("fnp8-compliance"),
                Set.of("CN=GRP_Compliance,OU=Groups,O=ISVD")
        ));
        DEV_PERSONAS.put("admin", new DevPersona(
                "admin",
                "Platform Administrator (Geen Inhoud)",
                Set.of("admin", "fnp8-admin"),
                Set.of("CN=GRP_PlatformAdmins,OU=Groups,O=ISVD")
        ));
        DEV_PERSONAS.put("techbeheer", new DevPersona(
                "techbeheer",
                "Technisch Beheerder (Geen Inhoud)",
                Set.of("fnp8-tech-admin"),
                Set.of("CN=GRP_TechBeheer,OU=Groups,O=ISVD")
        ));
    }

    @Inject
    WopiConfig config;

    @Inject
    KeycloakOidcClient oidcClient;

    public Map<String, DevPersona> devPersonas() {
        return DEV_PERSONAS;
    }

    public boolean canWrite(GatewayPrincipal principal) {
        return principal != null && principal.hasAnyRoleOrGroup(config.editorRoles());
    }

    public Optional<OidcSessionStore.OidcSession> resolveOidcSession(RoutingContext ctx) {
        Cookie cookie = ctx.request().getCookie(KeycloakOidcClient.SESSION_COOKIE);
        if (cookie == null || cookie.getValue() == null || cookie.getValue().isBlank()) {
            return Optional.empty();
        }
        return oidcClient.findSession(cookie.getValue());
    }

    public Optional<GatewayPrincipal> resolve(RoutingContext ctx) {
        String mode = config.authMode() == null ? "oidc" : config.authMode().trim().toLowerCase(Locale.ROOT);
        boolean devPersonasAllowed = !RuntimeMode.current().isProduction()
                && ("dev-users".equals(mode) || "hybrid".equals(mode));

        String explicitDevUser = ctx.request().getParam("user");
        boolean hasExplicitDevUser = devPersonasAllowed
                && explicitDevUser != null
                && !explicitDevUser.isBlank()
                && DEV_PERSONAS.containsKey(explicitDevUser.trim().toLowerCase(Locale.ROOT));

        // 1. Active OIDC browser session cookie
        if (!hasExplicitDevUser) {
            Optional<OidcSessionStore.OidcSession> oidcSession = resolveOidcSession(ctx);
            if (oidcSession.isPresent()) {
                return Optional.of(oidcSession.get().principal());
            }
        }

        // 2. Authorization: Bearer <jwt> — ALWAYS cryptographically verified via JwksJwtVerifier
        String authHeader = ctx.request().getHeader("Authorization");
        if (authHeader != null && authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String jwt = authHeader.substring(7).trim();
            Optional<GatewayPrincipal> verified = oidcClient.verifyBearerToken(jwt);
            if (verified.isPresent()) {
                return verified;
            }
            return Optional.empty();
        }

        if (!devPersonasAllowed) {
            return Optional.empty();
        }

        // 3. Dev/test personas (never active in LaunchMode.NORMAL)
        String requestedUser = explicitDevUser;
        if (requestedUser == null || requestedUser.isBlank()) {
            requestedUser = ctx.request().getHeader("X-Wopi-Dev-User");
        }
        String key = (requestedUser == null || requestedUser.isBlank())
                ? "elwin"
                : requestedUser.trim().toLowerCase(Locale.ROOT);
        DevPersona persona = DEV_PERSONAS.getOrDefault(key, DEV_PERSONAS.get("elwin"));
        return Optional.of(GatewayPrincipal.devPersona(
                persona.userId(), persona.displayName(), persona.roles(), persona.groups()
        ));
    }

    public record DevPersona(String userId, String displayName, Set<String> roles, Set<String> groups) {
    }
}
