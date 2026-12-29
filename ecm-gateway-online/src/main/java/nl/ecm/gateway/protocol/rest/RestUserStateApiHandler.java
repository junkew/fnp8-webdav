package nl.ecm.gateway.protocol.rest;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import nl.ecm.gateway.core.state.UserFavorite;
import nl.ecm.gateway.core.state.UserSubscription;
import nl.ecm.gateway.protocol.http.VertxJsonBridge;

/**
 * Focused REST/JSON v1 handler for per-user Favorites and Notification Subscriptions.
 */
@ApplicationScoped
public class RestUserStateApiHandler {

    private final AppStateStoreRegistry stateRegistry;
    private final RepositoryRegistry repositoryRegistry;

    @Inject
    public RestUserStateApiHandler(
            AppStateStoreRegistry stateRegistry,
            RepositoryRegistry repositoryRegistry
    ) {
        this.stateRegistry = stateRegistry;
        this.repositoryRegistry = repositoryRegistry;
    }

    public void listFavorites(RoutingContext ctx, GatewayPrincipal principal) {
        AppStateStore state = stateRegistry.active();
        FilteringDavRepository repo = repositoryRegistry.active();
        List<UserFavorite> raw = state.listFavorites(principal.userId());

        JsonArray items = new JsonArray();
        for (UserFavorite fav : raw) {
            DavPath nodePath = DavPath.of(fav.nodePath());
            if (repo.find(principal, nodePath).isEmpty()) {
                continue;
            }
            items.add(VertxJsonBridge.toVertx(fav.toJson()));
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("userId", principal.userId())
                .put("stateBackend", state.backendName())
                .put("favorites", items));
    }

    public void saveFavorite(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        String rawPath = body.getString("path");
        if (rawPath == null || rawPath.isBlank()) {
            throw DavException.badRequest("Missing 'path'");
        }
        DavPath path = DavPath.of(rawPath);
        DavNode node = repositoryRegistry.active().find(principal, path)
                .orElseThrow(() -> DavException.notFound("Node not found: " + path));

        UserFavorite fav = new UserFavorite(
                principal.userId(),
                node.id(),
                node.path().value(),
                body.getString("label", node.path().isRoot() ? "/" : node.displayName()),
                node.isCollection(),
                Instant.now()
        );
        UserFavorite saved = stateRegistry.active().saveFavorite(fav);
        RestApiRouterRegistrar.sendJson(ctx, 201, new JsonObject()
                .put("ok", true)
                .put("favorite", VertxJsonBridge.toVertx(saved.toJson())));
    }

    public void removeFavorite(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath path = RestContentApiHandler.parsePathParam(ctx, null);
        if (path == null) {
            throw DavException.badRequest("Query parameter 'path' is required");
        }
        boolean removed = stateRegistry.active().removeFavorite(principal.userId(), path.value());
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", removed)
                .put("path", path.value()));
    }

    public void listSubscriptions(RoutingContext ctx, GatewayPrincipal principal) {
        AppStateStore state = stateRegistry.active();
        JsonArray items = new JsonArray();
        for (UserSubscription sub : state.listSubscriptions(principal.userId())) {
            items.add(VertxJsonBridge.toVertx(sub.toJson()));
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("userId", principal.userId())
                .put("stateBackend", state.backendName())
                .put("subscriptions", items));
    }

    public void saveSubscription(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        String rawPath = body.getString("path");
        if (rawPath == null || rawPath.isBlank()) {
            throw DavException.badRequest("Missing 'path'");
        }
        DavPath path = DavPath.of(rawPath);
        DavNode node = repositoryRegistry.active().find(principal, path)
                .orElseThrow(() -> DavException.notFound("Node not found: " + path));

        List<String> events = new ArrayList<>(AdminAuthorizationService.parseStringSet(body.getJsonArray("eventTypes")));
        UserSubscription sub = new UserSubscription(
                principal.userId(),
                node.id(),
                node.path().value(),
                events.isEmpty() ? UserSubscription.DEFAULT_EVENTS : events,
                Instant.now()
        );
        UserSubscription saved = stateRegistry.active().saveSubscription(sub);
        RestApiRouterRegistrar.sendJson(ctx, 201, new JsonObject()
                .put("ok", true)
                .put("subscription", VertxJsonBridge.toVertx(saved.toJson())));
    }

    public void removeSubscription(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath path = RestContentApiHandler.parsePathParam(ctx, null);
        if (path == null) {
            throw DavException.badRequest("Query parameter 'path' is required");
        }
        boolean removed = stateRegistry.active().removeSubscription(principal.userId(), path.value());
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", removed)
                .put("path", path.value()));
    }
}
