package nl.ecm.gateway.protocol.wopi;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import nl.ecm.gateway.core.config.RuntimeMode;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;

/**
 * Renders the Collabora Online folder browser ({@code /wopi/ui}) — including folder write-policy
 * badges, inline rule editor, interactive create test bar — and full-screen editor host page
 * ({@code /wopi/edit/:fileId}).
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
            String backendName,
            DavPath folderPath,
            FolderWritePolicy currentFolderPolicy,
            List<DavNode> children,
            GatewayPrincipal activeUser,
            boolean canWrite,
            boolean collaboraReachable,
            boolean oidcConfigured,
            boolean oidcLoggedIn,
            boolean hasMetadataValidator
    ) {
        boolean isKeycloakUser = activeUser.isKeycloakOidc();
        boolean showDevPersonas = !RuntimeMode.current().isProduction()
                && !"oidc".equalsIgnoreCase(config.authMode());
        String userQuerySuffix = isKeycloakUser ? "" : "&user=" + enc(activeUser.userId());
        String apiUserQuery = isKeycloakUser ? "" : "?user=" + enc(activeUser.userId());
        StringBuilder rows = new StringBuilder();

        if (!folderPath.isRoot()) {
            String parentUrl = "/wopi/ui?folder=" + enc(folderPath.parent().value()) + userQuerySuffix;
            rows.append("<tr><td><a class='link' href='").append(parentUrl).append("'>📁 .. (bovenliggende map)</a></td>")
                    .append("<td>Map</td><td>—</td><td>—</td><td>—</td></tr>");
        }

        for (DavNode node : children) {
            if (node instanceof DavCollection col) {
                FolderWritePolicy colPolicy = FolderWritePolicy.fromNode(col);
                String href = "/wopi/ui?folder=" + enc(col.path().value()) + userQuerySuffix;
                rows.append("<tr>")
                        .append("<td><a class='link' href='").append(href).append("'>📁 <strong>").append(esc(col.displayName())).append("</strong></a>")
                        .append(renderBusinessMetaBadges(col));
                if (!colPolicy.reason().isEmpty()) {
                    rows.append("<div class='muted' style='margin-top:3px;'>").append(esc(colPolicy.reason())).append("</div>");
                }
                rows.append("</td>")
                        .append("<td>Map</td>")
                        .append("<td>—</td>")
                        .append("<td>").append(renderPolicyBadges(colPolicy)).append("</td>")
                        .append("<td class='actions'>");
                if (canWrite) {
                    rows.append("<button type='button' class='btn ghost' onclick='openPolicyModal(this)' ")
                            .append("data-path='").append(esc(col.path().value())).append("' ")
                            .append("data-allow-files='").append(colPolicy.allowFiles()).append("' ")
                            .append("data-allow-subfolders='").append(colPolicy.allowSubfolders()).append("' ")
                            .append("data-exts='").append(esc(colPolicy.allowedExtensionsCsv())).append("' ")
                            .append("data-reason='").append(esc(colPolicy.reason())).append("'>")
                            .append("⚙ Mapregels</button>");
                } else {
                    rows.append("<span class='muted'>Alleen-lezen</span>");
                }
                rows.append("</td></tr>");
            } else if (node instanceof DavDocument doc) {
                boolean virtualInfo = "true".equalsIgnoreCase(
                        doc.customProperties().get(FolderWritePolicy.PROP_INTERNAL_VIRTUAL_INFO)
                );
                if (virtualInfo) {
                    rows.append("<tr>")
                            .append("<td>ℹ️ <strong>").append(esc(doc.displayName())).append("</strong>")
                            .append("<div class='muted' style='margin-top:2px;'>Automatisch gegenereerd uitlegbestand voor Verkenner</div></td>")
                            .append("<td><span class='badge info'>Alleen-lezen</span></td>")
                            .append("<td>").append(formatSize(doc.contentLength())).append("</td>")
                            .append("<td><span class='badge warn'>Mapregels</span></td>")
                            .append("<td class='actions'><a class='btn ghost' href='")
                            .append(esc(doc.path().toHref(false)))
                            .append("' target='_blank'>Bekijken</a></td></tr>");
                    continue;
                }

                String fileId = WopiFileIdCodec.encode(doc.path());
                Optional<WopiSessionCoordinator.LockStatus> lock = sessionCoordinator.inspectLock(doc.path());
                String lockBadge = renderLockBadge(lock);
                boolean supported = isOfficeEditable(doc.displayName());
                String editUrl = "/wopi/edit/" + fileId + (isKeycloakUser ? "" : "?user=" + enc(activeUser.userId()));
                String secondTabUrl = "/wopi/edit/" + fileId + "?user=" + ("collega".equals(activeUser.userId()) ? "elwin" : "collega");
                String validateUrl = "/wopi/metadata/validate?path=" + enc(doc.path().value());

                rows.append("<tr>")
                        .append("<td>📄 <strong>").append(esc(doc.displayName())).append("</strong>")
                        .append(renderBusinessMetaBadges(doc))
                        .append("</td>")
                        .append("<td><code>v").append(esc(doc.versionLabel())).append("</code>")
                        .append(doc.checkedOut() ? " <span class='badge warn'>Reservation</span>" : "")
                        .append("</td>")
                        .append("<td>").append(formatSize(doc.contentLength())).append("</td>")
                        .append("<td>").append(lockBadge).append("</td>")
                        .append("<td class='actions'>");
                if (supported) {
                    String btnLabel = canWrite ? "Openen in Collabora" : "Alleen-lezen in Collabora";
                    rows.append("<a class='btn primary' href='").append(editUrl).append("' target='_blank'>").append(btnLabel).append("</a> ");
                    if (showDevPersonas) {
                        rows.append("<a class='btn ghost' href='").append(secondTabUrl).append("' target='_blank'>+ 2e gebruiker</a> ");
                    }
                } else {
                    rows.append("<span class='muted'>Geen Office-bestand</span> ");
                }
                if (hasMetadataValidator) {
                    rows.append("<a class='btn ghost' href='").append(validateUrl).append("' target='_blank'>Metadata / ACL</a>");
                }
                rows.append("</td></tr>");
            }
        }

        if (children.isEmpty()) {
            rows.append("<tr><td colspan='5' class='muted'>Geen zichtbare documenten in deze map.</td></tr>");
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
        if (showDevPersonas) {
            for (Map.Entry<String, WopiIdentityResolver.DevPersona> e : identityResolver.devPersonas().entrySet()) {
                boolean selected = !isKeycloakUser && e.getKey().equals(activeUser.userId());
                String url = "/wopi/ui?folder=" + enc(folderPath.value()) + "&user=" + enc(e.getKey());
                authControls.append("<a class='pill ").append(selected ? "active" : "").append("' href='").append(url).append("'>")
                        .append(esc(e.getValue().displayName())).append("</a> ");
            }
        }

        String collaboraStatus = collaboraReachable
                ? "<span class='badge ok'>Collabora Online actief (" + esc(config.collaboraUrl()) + ")</span>"
                : "<span class='badge err'>Collabora niet bereikbaar op " + esc(config.collaboraUrl()) + "</span>";

        String currentPolicyBanner = renderCurrentFolderBanner(folderPath, currentFolderPolicy);
        String currentFolderPolicyButton = canWrite
                ? "<button type='button' class='btn ghost' onclick='openPolicyModal(this)' "
                + "data-path='" + esc(folderPath.value()) + "' "
                + "data-allow-files='" + currentFolderPolicy.allowFiles() + "' "
                + "data-allow-subfolders='" + currentFolderPolicy.allowSubfolders() + "' "
                + "data-exts='" + esc(currentFolderPolicy.allowedExtensionsCsv()) + "' "
                + "data-reason='" + esc(currentFolderPolicy.reason()) + "'>⚙ Mapregels huidige map</button>"
                : "";

        String quickCreateBar = canWrite
                ? "<div class='bar'>"
                + "<div style='display:flex;align-items:center;gap:8px;flex-wrap:wrap;width:100%;'>"
                + "<span class='muted'>Snel testen in <code>" + esc(folderPath.value()) + "</code>:</span>"
                + "<input id='quickName' class='input' type='text' placeholder='bijv. @structuur Klanten of @vertrouwelijk Contract.pdf' style='flex:1;min-width:240px;'/>"
                + "<button type='button' class='btn primary' onclick='createItem(\"file\")'>+ Nieuw bestand</button>"
                + "<button type='button' class='btn ghost' onclick='createItem(\"folder\")'>+ Nieuwe map</button>"
                + currentFolderPolicyButton
                + "</div>"
                + "<div class='muted' style='width:100%;font-size:12px;line-height:1.5;'>"
                + "<strong>Map-conventies:</strong> <code>@structuur Klanten</code> &middot; <code>@pdf Facturen</code> &middot; "
                + "<code>@office Docs</code> &middot; <code>@archief 2025</code> &middot; <code>@zaak=Z-2026-0042 Janssen</code> &middot; "
                + "<code>@dossier=Z-2026-0050 Bakker</code><br/>"
                + "<strong>Bestand-conventies:</strong> <code>@vertrouwelijk Contract.pdf</code> &middot; <code>@intern Notitie.docx</code> &middot; "
                + "<code>@definitief Rapport.pdf</code> &middot; <code>@concept Memo.docx</code> &middot; <code>@type=Factuur 2026.pdf</code> "
                + "(Windows-veilig: geen <code>:</code> gebruiken)"
                + "</div>"
                + "<div id='actionFeedback' style='display:none;width:100%;margin-top:8px;'></div>"
                + "</div>"
                : "";

        return """
                <!DOCTYPE html>
                <html lang="nl">
                <head>
                  <meta charset="utf-8"/>
                  <meta name="viewport" content="width=device-width, initial-scale=1"/>
                  <title>ECM Gateway — Collabora Online (WOPI)</title>
                  <style>
                    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }
                    header { background: #1e293b; border-bottom: 1px solid #334155; padding: 16px 24px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
                    h1 { margin: 0; font-size: 18px; }
                    main { max-width: 1120px; margin: 24px auto; padding: 0 20px; }
                    .bar { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px 18px; margin-bottom: 16px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
                    .alert { border-radius: 10px; padding: 14px 18px; margin-bottom: 16px; font-size: 14px; line-height: 1.45; }
                    .alert.warn { background: #451a03; border: 1px solid #b45309; color: #fde68a; }
                    .alert.err { background: #450a0a; border: 1px solid #dc2626; color: #fecaca; }
                    .alert.ok { background: #064e3b; border: 1px solid #10b981; color: #a7f3d0; }
                    .pill { display: inline-block; padding: 6px 12px; border-radius: 999px; text-decoration: none; font-size: 13px; background: #334155; color: #cbd5e1; margin-right: 6px; }
                    .pill.active { background: #2563eb; color: #fff; font-weight: 600; }
                    table { width: 100%%; border-collapse: collapse; background: #1e293b; border: 1px solid #334155; border-radius: 10px; overflow: hidden; }
                    th, td { padding: 12px 14px; text-align: left; border-bottom: 1px solid #334155; font-size: 14px; vertical-align: middle; }
                    th { background: #0f172a; color: #94a3b8; font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
                    .link { color: #60a5fa; text-decoration: none; }
                    .link:hover { text-decoration: underline; }
                    .btn { display: inline-block; padding: 6px 11px; border-radius: 6px; text-decoration: none; font-size: 13px; font-weight: 500; border: none; cursor: pointer; }
                    .btn.primary { background: #2563eb; color: #fff; }
                    .btn.primary:hover { background: #1d4ed8; }
                    .btn.ghost { background: #334155; color: #e2e8f0; }
                    .btn.ghost:hover { background: #475569; }
                    .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; margin-right: 4px; margin-bottom: 2px; }
                    .badge.ok { background: #064e3b; color: #6ee7b7; }
                    .badge.warn { background: #78350f; color: #fcd34d; }
                    .badge.err { background: #7f1d1d; color: #fca5a5; }
                    .badge.info { background: #1e3a8a; color: #93c5fd; }
                    .muted { color: #94a3b8; font-size: 13px; }
                    code { background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 12px; }
                    .input { background: #0f172a; border: 1px solid #475569; color: #e2e8f0; border-radius: 6px; padding: 7px 10px; font-size: 13px; }
                    .modal-backdrop { position: fixed; inset: 0; background: rgba(15, 23, 42, .75); display: none; align-items: center; justify-content: center; z-index: 50; }
                    .modal { background: #1e293b; border: 1px solid #475569; border-radius: 12px; padding: 20px 22px; width: min(500px, 92vw); box-shadow: 0 20px 45px rgba(0,0,0,.5); }
                    .modal h2 { margin: 0 0 12px 0; font-size: 16px; }
                    .field { margin-bottom: 12px; }
                    .field label { display: block; font-size: 13px; color: #cbd5e1; margin-bottom: 4px; }
                    .field input[type='text'], .field textarea { width: 100%%; box-sizing: border-box; background: #0f172a; border: 1px solid #475569; color: #e2e8f0; border-radius: 6px; padding: 8px 10px; font-size: 13px; font-family: inherit; }
                    .check-row { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; font-size: 14px; }
                    .modal-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 14px; }
                  </style>
                </head>
                <body>
                  <header>
                    <div>
                      <h1>ECM Gateway — Collabora Online (WOPI) &amp; WebDAV</h1>
                      <div class="muted">Backend: <code>%s</code> &middot; Map: <code>%s</code> &middot; Checkpoint: <code>%ds</code> &middot; Auth: <code>%s</code></div>
                    </div>
                    <div>%s</div>
                  </header>
                  <main>
                    <div class="bar">
                      <div>
                        <div class="muted" style="margin-bottom:6px;">Actieve gebruiker (%s):</div>
                        <div>%s</div>
                        <div class="muted" style="margin-top:6px;">Rollen: <code>%s</code> &middot; Groepen: <code>%s</code> &middot; Schrijfrechten: <strong>%s</strong></div>
                      </div>
                    </div>
                    %s
                    %s
                    <table>
                      <thead>
                        <tr><th>Naam</th><th>Versie / Type</th><th>Grootte</th><th>Status / Mapregels</th><th>Acties</th></tr>
                      </thead>
                      <tbody>%s</tbody>
                    </table>
                  </main>

                  <div id="policyBackdrop" class="modal-backdrop">
                    <div class="modal">
                      <h2>⚙ Mapregels bewerken: <code id="policyPathLabel"></code></h2>
                      <div class="muted" style="margin-bottom:12px;">Opgeslagen als folder-kenmerken (<code>.ecm-folder.json</code> op filesystem of folder-properties op FileNet) en direct actief in WebDAV &amp; WOPI.</div>
                      <input type="hidden" id="policyPath"/>
                      <div class="check-row"><input type="checkbox" id="policyAllowFiles"/><label for="policyAllowFiles">Bestanden aanmaken toegestaan (<code>allowFiles</code>)</label></div>
                      <div class="check-row"><input type="checkbox" id="policyAllowSubfolders"/><label for="policyAllowSubfolders">Submappen aanmaken toegestaan (<code>allowSubfolders</code>)</label></div>
                      <div class="field">
                        <label for="policyExts">Toegestane extensies (leeg = alles, bijv. <code>.pdf, .docx</code>)</label>
                        <input type="text" id="policyExts" placeholder=".pdf, .docx"/>
                      </div>
                      <div class="field">
                        <label for="policyReason">Reden / uitleg voor eindgebruikers (verschijnt in UI en <code>_INFO_*.txt</code>)</label>
                        <textarea id="policyReason" rows="3" placeholder="Bijv. Structuurmap: plaats bestanden in een onderliggende zaakmap."></textarea>
                      </div>
                      <div id="policyModalError" class="alert err" style="display:none;margin-bottom:10px;"></div>
                      <div class="modal-actions">
                        <button type="button" class="btn ghost" onclick="closePolicyModal()">Annuleren</button>
                        <button type="button" class="btn primary" onclick="savePolicy()">Opslaan</button>
                      </div>
                    </div>
                  </div>

                  <script>
                    const API_USER_QUERY = '%s';
                    const CURRENT_FOLDER = '%s';

                    function openPolicyModal(btn) {
                      document.getElementById('policyPath').value = btn.dataset.path;
                      document.getElementById('policyPathLabel').textContent = btn.dataset.path;
                      document.getElementById('policyAllowFiles').checked = btn.dataset.allowFiles !== 'false';
                      document.getElementById('policyAllowSubfolders').checked = btn.dataset.allowSubfolders !== 'false';
                      document.getElementById('policyExts').value = btn.dataset.exts || '';
                      document.getElementById('policyReason').value = btn.dataset.reason || '';
                      const err = document.getElementById('policyModalError');
                      err.style.display = 'none';
                      err.textContent = '';
                      document.getElementById('policyBackdrop').style.display = 'flex';
                    }

                    function closePolicyModal() {
                      document.getElementById('policyBackdrop').style.display = 'none';
                    }

                    async function savePolicy() {
                      const err = document.getElementById('policyModalError');
                      err.style.display = 'none';
                      const payload = {
                        path: document.getElementById('policyPath').value,
                        allowFiles: document.getElementById('policyAllowFiles').checked,
                        allowSubfolders: document.getElementById('policyAllowSubfolders').checked,
                        allowedExtensions: document.getElementById('policyExts').value,
                        reason: document.getElementById('policyReason').value
                      };
                      try {
                        const res = await fetch('/wopi/folder/policy' + API_USER_QUERY, {
                          method: 'POST',
                          headers: { 'Content-Type': 'application/json' },
                          body: JSON.stringify(payload)
                        });
                        const data = await res.json();
                        if (!res.ok || !data.ok) {
                          err.textContent = data.error || ('Fout ' + res.status);
                          err.style.display = 'block';
                          return;
                        }
                        window.location.reload();
                      } catch (e) {
                        err.textContent = 'Netwerkfout: ' + e;
                        err.style.display = 'block';
                      }
                    }

                    async function createItem(type) {
                      const nameInput = document.getElementById('quickName');
                      const fb = document.getElementById('actionFeedback');
                      const name = (nameInput.value || '').trim();
                      if (!name) {
                        fb.className = 'alert warn';
                        fb.textContent = 'Vul eerst een bestands- of mapnaam in.';
                        fb.style.display = 'block';
                        return;
                      }
                      try {
                        const res = await fetch('/wopi/folder/create' + API_USER_QUERY, {
                          method: 'POST',
                          headers: { 'Content-Type': 'application/json' },
                          body: JSON.stringify({ folder: CURRENT_FOLDER, type: type, name: name })
                        });
                        const data = await res.json();
                        if (!res.ok || !data.ok) {
                          fb.className = 'alert err';
                          fb.textContent = '🚫 Geblokkeerd (' + res.status + '): ' + (data.error || 'Niet toegestaan');
                          fb.style.display = 'block';
                          return;
                        }
                        fb.className = 'alert ok';
                        fb.textContent = '✅ ' + (data.message || 'Aangemaakt');
                        fb.style.display = 'block';
                        setTimeout(() => window.location.reload(), 600);
                      } catch (e) {
                        fb.className = 'alert err';
                        fb.textContent = 'Netwerkfout: ' + e;
                        fb.style.display = 'block';
                      }
                    }
                  </script>
                </body>
                </html>
                """.formatted(
                esc(backendName),
                esc(folderPath.value()),
                config.minorCheckpointIntervalSeconds(),
                esc(config.authMode()),
                collaboraStatus,
                esc(activeUser.authType().name()),
                authControls.toString(),
                esc(activeUser.roles().isEmpty() ? "(geen)" : String.join(", ", activeUser.roles())),
                esc(activeUser.groups().isEmpty() ? "(geen)" : String.join(", ", activeUser.groups())),
                canWrite ? "JA (Editor)" : "NEE (Alleen-lezen)",
                currentPolicyBanner,
                quickCreateBar,
                rows.toString(),
                jsEsc(apiUserQuery),
                jsEsc(folderPath.value())
        );
    }

    public String renderEditorHostPage(
            DavDocument doc,
            GatewayPrincipal user,
            boolean canWrite,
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
                  <title>%s — Collabora Online (ECM Gateway)</title>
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
                canWrite ? "Editor" : "Alleen-lezen",
                enc(doc.path().parent().value()),
                user.isKeycloakOidc() ? "" : "&user=" + enc(user.userId()),
                esc(formAction),
                esc(issuedToken.accessToken()),
                issuedToken.accessTokenTtlMillis()
        );
    }

    private static String renderCurrentFolderBanner(DavPath folderPath, FolderWritePolicy policy) {
        if (!policy.isRestricted() && policy.reason().isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("<div class='alert warn'>");
        sb.append("<strong>🔒 Actieve mapregels voor <code>").append(esc(folderPath.value())).append("</code>:</strong> ");
        sb.append(renderPolicyBadges(policy));
        if (!policy.reason().isEmpty()) {
            sb.append("<div style='margin-top:6px;'><strong>Reden:</strong> ").append(esc(policy.reason())).append("</div>");
        }
        sb.append("</div>");
        return sb.toString();
    }

    private static String renderPolicyBadges(FolderWritePolicy policy) {
        if (!policy.isRestricted()) {
            return "<span class='badge ok'>Vrij</span>";
        }
        StringBuilder sb = new StringBuilder();
        if (!policy.allowFiles()) {
            sb.append("<span class='badge err'>🔒 Geen bestanden</span>");
        } else if (!policy.allowedExtensions().isEmpty()) {
            sb.append("<span class='badge warn'>📄 Alleen ")
                    .append(esc(policy.allowedExtensionsCsv()))
                    .append("</span>");
        }
        if (!policy.allowSubfolders()) {
            sb.append("<span class='badge err'>🚫 Geen submappen</span>");
        }
        return sb.toString();
    }

    private static String renderBusinessMetaBadges(DavNode node) {
        if (node.customProperties() == null || node.customProperties().isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<DavPropertyName, String> e : node.customProperties().entrySet()) {
            String ns = e.getKey().namespaceUri();
            String val = e.getValue();
            if (val == null || val.isBlank()
                    || FolderWritePolicy.POLICY_NAMESPACE.equals(ns)
                    || FolderWritePolicy.INTERNAL_NAMESPACE.equals(ns)) {
                continue;
            }
            sb.append(" <span class='badge info'>🏷 ")
                    .append(esc(e.getKey().localName()))
                    .append(": ")
                    .append(esc(val))
                    .append("</span>");
        }
        return sb.toString();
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

    private static String jsEsc(String s) {
        if (s == null) {
            return "";
        }
        return s.replace("\\", "\\\\")
                .replace("'", "\\'")
                .replace("\"", "\\\"")
                .replace("<", "\\u003c")
                .replace(">", "\\u003e")
                .replace("/", "\\/")
                .replace("\r", "\\r")
                .replace("\n", "\\n");
    }
}
