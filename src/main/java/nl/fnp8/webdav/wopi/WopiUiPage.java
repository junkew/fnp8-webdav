package nl.fnp8.webdav.wopi;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.spi.DavCollection;
import nl.fnp8.webdav.spi.DavDocument;
import nl.fnp8.webdav.spi.DavNode;
import nl.fnp8.webdav.spi.DavPath;

/**
 * Renders the lightweight browser launcher ({@code /wopi/ui}) and full-screen Collabora Online
 * editor host page ({@code /wopi/edit/{fileId}}) for testing FileNet documents, RBAC roles,
 * and multi-user co-authoring.
 */
@ApplicationScoped
public class WopiUiPage {

    private static final Set<String> SUPPORTED_EXTS = Set.of(
            "docx", "doc", "odt", "rtf", "txt",
            "xlsx", "xls", "ods", "csv",
            "pptx", "ppt", "odp", "pdf"
    );

    @Inject
    WopiConfig config;

    @Inject
    WopiIdentityResolver identityResolver;

    @Inject
    WopiSessionCoordinator sessionCoordinator;

    public String renderFolderBrowser(
            DavPath folderPath,
            List<DavNode> children,
            WopiPrincipal activeUser,
            boolean collaboraReachable,
            boolean oidcConfigured,
            boolean oidcLoggedIn
    ) {
        boolean isKeycloakUser = "keycloak-oidc".equals(activeUser.authSource());
        String userQuerySuffix = isKeycloakUser ? "" : "&user=" + enc(activeUser.userId());
        StringBuilder rows = new StringBuilder();

        if (!folderPath.isRoot()) {
            String parentUrl = "/wopi/ui?folder=" + enc(folderPath.parent().value()) + userQuerySuffix;
            rows.append("<tr><td><a class='link' href='").append(parentUrl).append("'>📁 .. (bovenliggende map)</a></td>")
                    .append("<td>Map</td><td>—</td><td>—</td><td>—</td></tr>");
        }

        for (DavNode node : children) {
            if (node instanceof DavCollection col) {
                String href = "/wopi/ui?folder=" + enc(col.path().value()) + userQuerySuffix;
                rows.append("<tr>")
                        .append("<td><a class='link' href='").append(href).append("'>📁 ").append(esc(col.displayName())).append("</a></td>")
                        .append("<td>Map</td><td>—</td><td>—</td><td>—</td>")
                        .append("</tr>");
            } else if (node instanceof DavDocument doc) {
                String fileId = WopiFileIdCodec.encode(doc.path());
                Optional<WopiSessionCoordinator.LockStatus> lock = sessionCoordinator.inspectLock(doc.path());
                String lockBadge = renderLockBadge(lock);
                boolean supported = isOfficeEditable(doc.displayName());
                String editUrl = "/wopi/edit/" + fileId + (isKeycloakUser ? "" : "?user=" + enc(activeUser.userId()));
                String secondTabUrl = "/wopi/edit/" + fileId + "?user=" + ("collega".equals(activeUser.userId()) ? "elwin" : "collega");
                String gqlUrl = "/wopi/graphql/validate?path=" + enc(doc.path().value());

                rows.append("<tr>")
                        .append("<td>📄 <strong>").append(esc(doc.displayName())).append("</strong></td>")
                        .append("<td><code>v").append(esc(doc.versionLabel())).append("</code>")
                        .append(doc.checkedOut() ? " <span class='badge warn'>Reservation</span>" : "")
                        .append("</td>")
                        .append("<td>").append(formatSize(doc.contentLength())).append("</td>")
                        .append("<td>").append(lockBadge).append("</td>")
                        .append("<td class='actions'>");
                if (supported) {
                    String btnLabel = activeUser.canWrite() ? "Openen in Collabora" : "Alleen-lezen in Collabora";
                    rows.append("<a class='btn primary' href='").append(editUrl).append("' target='_blank'>").append(btnLabel).append("</a> ");
                    if (!"oidc".equalsIgnoreCase(config.authMode())) {
                        rows.append("<a class='btn ghost' href='").append(secondTabUrl).append("' target='_blank' title='Open parallel in 2e tab als andere dev-gebruiker voor co-authoring'>+ 2e gebruiker</a> ");
                    }
                } else {
                    rows.append("<span class='muted'>Geen Office-bestand</span> ");
                }
                rows.append("<a class='btn ghost' href='").append(gqlUrl).append("' target='_blank' title='Valideer ACCE-rechten &amp; metadata via FileNet GraphQL'>GraphQL</a>");
                rows.append("</td></tr>");
            }
        }

        if (children.isEmpty()) {
            rows.append("<tr><td colspan='5' class='muted'>Geen documenten gevonden in deze map.</td></tr>");
        }

        StringBuilder authControls = new StringBuilder();
        if (oidcConfigured) {
            if (oidcLoggedIn) {
                authControls.append("<span class='badge ok' style='margin-right:8px;'>🔐 Keycloak OIDC actief</span>");
                if (!isKeycloakUser) {
                    authControls.append("<a class='pill' href='/wopi/ui?folder=").append(enc(folderPath.value())).append("'>Terug naar Keycloak-sessie</a> ");
                }
                authControls.append("<a class='btn ghost' style='margin-right:12px;' href='/wopi/oidc/logout'>Uitloggen (Keycloak)</a>");
            } else {
                authControls.append("<a class='btn primary' style='margin-right:12px;background:#059669;' href='/wopi/oidc/login'>🔐 Inloggen met Keycloak (ISVD)</a>");
            }
        }
        if (!"oidc".equalsIgnoreCase(config.authMode())) {
            for (Map.Entry<String, WopiIdentityResolver.DevPersona> e : identityResolver.devPersonas().entrySet()) {
                boolean selected = !isKeycloakUser && e.getKey().equals(activeUser.userId());
                String url = "/wopi/ui?folder=" + enc(folderPath.value()) + "&user=" + enc(e.getKey());
                authControls.append("<a class='pill ").append(selected ? "active" : "").append("' href='").append(url).append("'>")
                        .append(esc(e.getValue().displayName())).append("</a> ");
            }
        }

        String collaboraStatus = collaboraReachable
                ? "<span class='badge ok'>Collabora Online actief (" + esc(config.collaboraUrl()) + ")</span>"
                : "<span class='badge err'>Collabora nog niet bereikbaar op " + esc(config.collaboraUrl()) + "</span>";

        return """
                <!DOCTYPE html>
                <html lang="nl">
                <head>
                  <meta charset="utf-8"/>
                  <meta name="viewport" content="width=device-width, initial-scale=1"/>
                  <title>FileNet P8 — WOPI / Collabora Launcher</title>
                  <style>
                    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }
                    header { background: #1e293b; border-bottom: 1px solid #334155; padding: 16px 24px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
                    h1 { margin: 0; font-size: 18px; }
                    main { max-width: 1120px; margin: 24px auto; padding: 0 20px; }
                    .bar { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px 18px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
                    .pill { display: inline-block; padding: 6px 12px; border-radius: 999px; text-decoration: none; font-size: 13px; background: #334155; color: #cbd5e1; margin-right: 6px; }
                    .pill.active { background: #2563eb; color: #fff; font-weight: 600; }
                    table { width: 100%%; border-collapse: collapse; background: #1e293b; border: 1px solid #334155; border-radius: 10px; overflow: hidden; }
                    th, td { padding: 12px 14px; text-align: left; border-bottom: 1px solid #334155; font-size: 14px; }
                    th { background: #0f172a; color: #94a3b8; font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
                    .link { color: #60a5fa; text-decoration: none; }
                    .link:hover { text-decoration: underline; }
                    .btn { display: inline-block; padding: 6px 11px; border-radius: 6px; text-decoration: none; font-size: 13px; font-weight: 500; }
                    .btn.primary { background: #2563eb; color: #fff; }
                    .btn.primary:hover { background: #1d4ed8; }
                    .btn.ghost { background: #334155; color: #e2e8f0; }
                    .btn.ghost:hover { background: #475569; }
                    .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }
                    .badge.ok { background: #064e3b; color: #6ee7b7; }
                    .badge.warn { background: #78350f; color: #fcd34d; }
                    .badge.err { background: #7f1d1d; color: #fca5a5; }
                    .badge.info { background: #1e3a8a; color: #93c5fd; }
                    .muted { color: #94a3b8; font-size: 13px; }
                    code { background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 12px; }
                  </style>
                </head>
                <body>
                  <header>
                    <div>
                      <h1>FileNet P8 5.7 — Collabora Online (WOPI) &amp; WebDAV Gateway</h1>
                      <div class="muted">Map: <code>%s</code> &middot; Checkpoint-interval: <code>%ds</code> &middot; Auth: <code>%s</code></div>
                    </div>
                    <div>%s</div>
                  </header>
                  <main>
                    <div class="bar">
                      <div>
                        <div class="muted" style="margin-bottom:6px;">Actieve gebruiker / rollen (%s):</div>
                        <div>%s</div>
                        <div class="muted" style="margin-top:6px;">Rollen: <code>%s</code> &middot; ISVD-groepen: <code>%s</code> &middot; Schrijfrechten: <strong>%s</strong></div>
                      </div>
                    </div>
                    <table>
                      <thead>
                        <tr><th>Naam</th><th>FileNet versie</th><th>Grootte</th><th>Lock-status (WebDAV + WOPI)</th><th>Acties</th></tr>
                      </thead>
                      <tbody>%s</tbody>
                    </table>
                  </main>
                </body>
                </html>
                """.formatted(
                esc(folderPath.value()),
                config.minorCheckpointIntervalSeconds(),
                esc(config.authMode()),
                collaboraStatus,
                esc(activeUser.authSource()),
                authControls.toString(),
                esc(activeUser.roles().isEmpty() ? "(geen)" : String.join(", ", activeUser.roles())),
                esc(activeUser.groups().isEmpty() ? "(geen — configureer optioneel 'groups' mapper in Keycloak)" : String.join(", ", activeUser.groups())),
                activeUser.canWrite() ? "JA (Editor)" : "NEE (Alleen-lezen)",
                rows.toString()
        );
    }

    public String renderEditorHostPage(
            DavDocument doc,
            WopiPrincipal user,
            String editorActionUrl,
            WopiTokenService.IssuedToken issuedToken
    ) {
        String wopiSrc = stripTrailingSlash(config.hostUrl()) + "/wopi/files/" + issuedToken.fileId();
        String sep = editorActionUrl.contains("?") ? (editorActionUrl.endsWith("?") || editorActionUrl.endsWith("&") ? "" : "&") : "?";
        String formAction = editorActionUrl + sep + "WOPISrc=" + enc(wopiSrc) + "&lang=nl";

        return """
                <!DOCTYPE html>
                <html lang="nl">
                <head>
                  <meta charset="utf-8"/>
                  <title>%s — Collabora Online (FileNet P8)</title>
                  <style>
                    html, body { margin: 0; padding: 0; width: 100%%; height: 100%%; overflow: hidden; background: #0f172a; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; }
                    .topbar { height: 38px; background: #1e293b; color: #e2e8f0; border-bottom: 1px solid #334155; display: flex; align-items: center; justify-content: space-between; padding: 0 14px; font-size: 13px; }
                    .topbar a { color: #93c5fd; text-decoration: none; }
                    iframe { width: 100%%; height: calc(100%% - 39px); border: none; display: block; background: #fff; }
                  </style>
                </head>
                <body>
                  <div class="topbar">
                    <div>📄 <strong>%s</strong> (<code>v%s</code>) &middot; Gebruiker: <strong>%s</strong> (%s)</div>
                    <div><a href="/wopi/ui?folder=%s%s">← Terug naar map</a></div>
                  </div>
                  <form id="wopi_form" action="%s" method="post" target="collabora_frame">
                    <input type="hidden" name="access_token" value="%s"/>
                    <input type="hidden" name="access_token_ttl" value="%d"/>
                  </form>
                  <iframe id="collabora_frame" name="collabora_frame" allowfullscreen allow="clipboard-read; clipboard-write"></iframe>
                  <script>
                    document.getElementById('wopi_form').submit();
                  </script>
                </body>
                </html>
                """.formatted(
                esc(doc.displayName()),
                esc(doc.displayName()),
                esc(doc.versionLabel()),
                esc(user.displayName()),
                user.canWrite() ? "Editor" : "Alleen-lezen",
                enc(doc.path().parent().value()),
                "keycloak-oidc".equals(user.authSource()) ? "" : "&user=" + enc(user.userId()),
                esc(formAction),
                esc(issuedToken.accessToken()),
                issuedToken.accessTokenTtlMillis()
        );
    }

    private static String renderLockBadge(Optional<WopiSessionCoordinator.LockStatus> lock) {
        if (lock.isEmpty()) {
            return "<span class='badge ok'>Vrij</span>";
        }
        WopiSessionCoordinator.LockStatus ls = lock.get();
        if (ls.origin() == WopiSessionCoordinator.LockOrigin.WEBDAV) {
            return "<span class='badge err'>WebDAV lock (" + esc(ls.owner()) + ")</span>";
        }
        return "<span class='badge info'>WOPI sessie (" + esc(String.join(", ", ls.contributors())) + ")</span>";
    }

    private static boolean isOfficeEditable(String name) {
        if (name == null) {
            return false;
        }
        int dot = name.lastIndexOf('.');
        if (dot < 0 || dot == name.length() - 1) {
            return false;
        }
        return SUPPORTED_EXTS.contains(name.substring(dot + 1).toLowerCase(Locale.ROOT));
    }

    private static String formatSize(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        if (bytes < 1024 * 1024) {
            return String.format(Locale.ROOT, "%.1f KB", bytes / 1024.0);
        }
        return String.format(Locale.ROOT, "%.2f MB", bytes / (1024.0 * 1024.0));
    }

    private static String stripTrailingSlash(String url) {
        return url != null && url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    private static String enc(String s) {
        return URLEncoder.encode(s == null ? "" : s, StandardCharsets.UTF_8);
    }

    private static String esc(String s) {
        if (s == null) {
            return "";
        }
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }
}
