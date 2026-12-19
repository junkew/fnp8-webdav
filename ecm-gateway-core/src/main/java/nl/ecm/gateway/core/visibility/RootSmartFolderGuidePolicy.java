package nl.ecm.gateway.core.visibility;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.NodeWritePolicy;

/**
 * Synthesizes a read-only end-user cheat sheet ({@code _LEESMIJ_SLIMME_MAPPEN.txt}) in the
 * repository root ({@code /}) so Windows Explorer users can immediately see all smart folder
 * prefixes ({@code @structuur}, {@code @pdf}, {@code @office}, {@code @archief}, {@code @zaak=...}),
 * inherited metadata behavior, and the SharePoint Online / OneDrive drag-and-drop tip.
 */
@ApplicationScoped
public class RootSmartFolderGuidePolicy implements NodeWritePolicy {

    public static final String ROOT_GUIDE_NAME = "_LEESMIJ_SLIMME_MAPPEN.txt";

    private static final String GUIDE_TEXT = """
            ================================================================
            SLIMME MAPPEN & BESTANDEN — HANDLEIDING (Windows Verkenner)
            ================================================================

            1. WINDOWS VERKENNER NAAMREGELS (geldt voor mappen én bestanden)
               - Verboden tekens : \\ / : * ? " < > |   (dus GEEN dubbele punt ':')
               - Mag niet eindigen op een spatie of punt ('.')
               - Gebruik daarom altijd '@' of '[...]' als prefix (bijv. @structuur of [structuur])
               - Druk na het aanmaken/hernoemen met een prefix 1x op F5 in Verkenner
                 om de schone naam (zonder prefix) te zien.

            2. MAP-CONVENTIES (voor het aanmaken of hernoemen van FOLDERS)
               De prefix wordt automatisch gestript van de mapnaam en stelt direct
               de bijbehorende mapregels of metadata in.

               @structuur <mapnaam>
                 Actie     : Structuurmap (alleen submappen, geen losse bestanden)
                 Voorbeeld : @structuur Klantdossiers   -> map wordt 'Klantdossiers'

               @pdf <mapnaam>
                 Actie     : Alleen .pdf-bestanden toegestaan
                 Voorbeeld : @pdf Facturen              -> map wordt 'Facturen'

               @office <mapnaam>
                 Actie     : Alleen .docx, .xlsx, .pptx en .pdf toegestaan
                 Voorbeeld : @office Werkdocumenten     -> map wordt 'Werkdocumenten'

               @archief <mapnaam>
                 Actie     : Afgesloten archiefmap (geen bestanden en geen submappen)
                 Voorbeeld : @archief 2025              -> map wordt '2025'

               @zaak=<nummer> <mapnaam>
                 Actie     : Zet ZaakNummer=<nummer> op de map (erft over op alle bestanden erin!)
                 Voorbeeld : @zaak=Z-2026-0042 Janssen  -> map wordt 'Janssen' (ZaakNummer=Z-2026-0042)

               @dossier=<nummer> <mapnaam>   (of zonder nummer: @dossier <mapnaam>)
                 Actie     : Maakt in 1 stap een compleet zaakdossier met 3 vooringestelde submappen:
                             01-Werkdocumenten (@office), 02-Facturen (@pdf), 03-Definitief (@archief)
                 Voorbeeld : @dossier=Z-2026-0050 Bakker -> map 'Bakker' + 3 submappen + ZaakNummer

               Alternatieve notatie (ook Windows-veilig): [structuur] Klantdossiers, [dossier=Z-2026-0050] Bakker

            3. BESTAND-CONVENTIES (voor het aanmaken of hernoemen van BESTANDEN)
               De prefix wordt automatisch gestript van de bestandsnaam en zet direct
               de bijbehorende ECM-metadata op het document.

               @vertrouwelijk <bestand.ext>
                 Actie     : Zet Vertrouwelijkheid = Vertrouwelijk
                 Voorbeeld : @vertrouwelijk Contract.pdf    -> bestand wordt 'Contract.pdf'

               @intern <bestand.ext>
                 Actie     : Zet Vertrouwelijkheid = Intern
                 Voorbeeld : @intern Notulen.docx           -> bestand wordt 'Notulen.docx'

               @openbaar <bestand.ext>
                 Actie     : Zet Vertrouwelijkheid = Openbaar
                 Voorbeeld : @openbaar Persbericht.pdf      -> bestand wordt 'Persbericht.pdf'

               @definitief <bestand.ext>
                 Actie     : Zet DocumentStatus = Definitief
                 Voorbeeld : @definitief Jaarverslag.pdf    -> bestand wordt 'Jaarverslag.pdf'

               @concept <bestand.ext>
                 Actie     : Zet DocumentStatus = Concept
                 Voorbeeld : @concept Voorstel.docx         -> bestand wordt 'Voorstel.docx'

               @type=<soort> <bestand.ext>
                 Actie     : Zet DocumentType = <soort>
                 Voorbeeld : @type=Factuur 2026-001.pdf     -> bestand wordt '2026-001.pdf'

               @zaak=<nummer> <bestand.ext>
                 Actie     : Zet ZaakNummer = <nummer> op dit specifieke document
                 Voorbeeld : @zaak=Z-2026-0099 Bijlage.pdf  -> bestand wordt 'Bijlage.pdf'

               Alternatieve notatie (ook Windows-veilig): [vertrouwelijk] Contract.pdf

            4. OVERERVING, _INFO_*.txt & SHAREPOINT ONLINE
               - Metadata-overerving: bestanden die je in een zaakmap sleept erven
                 automatisch ZaakNummer, KlantNummer, Afdeling en DocumentType over.
               - _INFO_*.txt (en hover-tooltip): in getypeerde/beperkte mappen verschijnt
                 automatisch een sprekend alleen-lezen info-bestand (bijv.
                 _INFO_Alleen_lezen_archief.txt, _INFO_Alleen_submappen_geen_bestanden.txt,
                 _INFO_Alleen_PDF_toegestaan.txt of _INFO_Zaak_Z-2026-0042.txt).
                 Windows Verkenner toont deze naam direct in de hover-tooltip van de map!
               - SharePoint Online: klik in SharePoint 1x op 'Synchroniseren' of
                 'Snelkoppeling toevoegen aan Mijn bestanden' (OneDrive) en sleep bestanden
                 daarna direct vanuit Verkenner naar deze WebDAV-map.
               - Web UI: open http://localhost:8080/wopi/ui voor mapbeheer, metadata-badges
                 en bewerken in Collabora Online.

            ----------------------------------------------------------------
            Dit bestand is automatisch gegenereerd en alleen-lezen.
            """.replace("\n", "\r\n");

    private static final byte[] GUIDE_BYTES = GUIDE_TEXT.getBytes(StandardCharsets.UTF_8);
    private static final String GUIDE_ID = "{" + UUID.nameUUIDFromBytes("virtual-root-guide".getBytes(StandardCharsets.UTF_8))
            .toString().toUpperCase() + "}";
    private static final String GUIDE_ETAG = "\"root-guide-"
            + UUID.nameUUIDFromBytes(GUIDE_BYTES).toString().substring(0, 8) + "-" + GUIDE_BYTES.length + "\"";

    @Override
    public boolean isVirtualInfoFile(DavPath path) {
        return path != null && !path.isRoot() && path.parent().isRoot()
                && ROOT_GUIDE_NAME.equalsIgnoreCase(path.name());
    }

    @Override
    public Optional<DavDocument> synthesizeVirtualInfoFile(GatewayPrincipal principal, DavCollection folder) {
        if (folder == null || !folder.path().isRoot()) {
            return Optional.empty();
        }
        DavPath filePath = DavPath.of("/" + ROOT_GUIDE_NAME);
        Instant modified = folder.lastModifiedAt() != null
                ? folder.lastModifiedAt().truncatedTo(ChronoUnit.SECONDS)
                : Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Map<DavPropertyName, String> props = new LinkedHashMap<>();
        props.put(FolderWritePolicy.PROP_INTERNAL_READONLY, "true");
        props.put(FolderWritePolicy.PROP_INTERNAL_VIRTUAL_INFO, "true");

        return Optional.of(new DavDocument(
                filePath,
                GUIDE_ID,
                ROOT_GUIDE_NAME,
                "text/plain; charset=utf-8",
                GUIDE_BYTES.length,
                modified,
                modified,
                GUIDE_ETAG,
                "1.0",
                false,
                props
        ));
    }

    @Override
    public Optional<DavContentStream> openVirtualInfoFile(
            GatewayPrincipal principal,
            DavCollection folder,
            DavPath filePath
    ) {
        if (folder == null || !folder.path().isRoot() || !isVirtualInfoFile(filePath)) {
            return Optional.empty();
        }
        Instant modified = folder.lastModifiedAt() != null
                ? folder.lastModifiedAt().truncatedTo(ChronoUnit.SECONDS)
                : Instant.now().truncatedTo(ChronoUnit.SECONDS);
        return Optional.of(new DavContentStream(
                new ByteArrayInputStream(GUIDE_BYTES),
                "text/plain; charset=utf-8",
                GUIDE_BYTES.length,
                GUIDE_ETAG,
                modified
        ));
    }
}
