package nl.ecm.gateway.protocol.wopi;

import io.vertx.core.http.HttpMethod;
import io.vertx.ext.web.Router;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.observability.GatewayWireTapFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Pure Vert.x route registrar for the WOPI Host module ({@code /wopi/*}), delegating execution to
 * focused SRP handlers: {@link WopiOidcHandler}, {@link WopiUiHandler}, and {@link WopiFileHandler}.
 */
@ApplicationScoped
public class WopiRouterRegistrar {

    private static final Logger LOG = LoggerFactory.getLogger(WopiRouterRegistrar.class);

    @Inject
    WopiConfig wopiConfig;

    @Inject
    GatewayWireTapFilter wireTapFilter;

    @Inject
    WopiOidcHandler oidcHandler;

    @Inject
    WopiUiHandler uiHandler;

    @Inject
    WopiFileHandler fileHandler;

    void registerRoutes(@Observes Router router) {
        if (!wopiConfig.enabled()) {
            LOG.info("WOPI Host module is disabled (wopi.enabled=false)");
            return;
        }

        router.route("/wopi/*").order(-500).handler(wireTapFilter::handleWopi);

        // OIDC browser authentication
        router.route(HttpMethod.GET, "/wopi/oidc/login").order(-50).handler(oidcHandler::login);
        router.route(HttpMethod.GET, "/wopi/oidc/callback").order(-50).handler(oidcHandler::callback);
        router.route(HttpMethod.GET, "/wopi/oidc/logout").order(-50).handler(oidcHandler::logout);
        router.route(HttpMethod.POST, "/wopi/oidc/logout").order(-50).handler(oidcHandler::logout);

        // Browser launcher, folder policy management, token minting & optional ECM metadata validator
        router.route(HttpMethod.GET, "/wopi/ui").order(-50).handler(uiHandler::renderUiBrowser);
        router.route(HttpMethod.POST, "/wopi/folder/policy").order(-50).handler(uiHandler::updateFolderPolicy);
        router.route(HttpMethod.POST, "/wopi/folder/create").order(-50).handler(uiHandler::createInFolder);
        router.route(HttpMethod.GET, "/wopi/edit/:fileId").order(-50).handler(uiHandler::renderEditPage);
        router.route(HttpMethod.POST, "/wopi/token").order(-50).handler(uiHandler::mintToken);
        router.route(HttpMethod.GET, "/wopi/metadata/validate").order(-50).handler(uiHandler::validateMetadata);

        // WOPI Host REST API
        router.route(HttpMethod.GET, "/wopi/files/:fileId").order(-50).handler(fileHandler::checkFileInfo);
        router.route(HttpMethod.GET, "/wopi/files/:fileId/contents").order(-50).handler(fileHandler::getFile);
        router.route(HttpMethod.POST, "/wopi/files/:fileId/contents").order(-50).handler(fileHandler::putFile);
        router.route(HttpMethod.POST, "/wopi/files/:fileId").order(-50).handler(fileHandler::lockOperation);

        LOG.info("WOPI Host Router initialized (collabora={}, hostUrl={}, auth={}, checkpointInterval={}s)",
                wopiConfig.collaboraUrl(), wopiConfig.hostUrl(), wopiConfig.authMode(), wopiConfig.minorCheckpointIntervalSeconds());
    }
}
