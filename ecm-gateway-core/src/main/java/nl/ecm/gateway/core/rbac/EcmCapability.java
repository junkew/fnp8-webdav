package nl.ecm.gateway.core.rbac;

import java.util.Locale;

import com.filenet.api.constants.AccessRight;

/**
 * Stable, technical ECM capability identifiers decoupled from mutable business role names.
 *
 * <p>Protocol adapters (WebDAV, REST/JSON, WOPI) always authorize against these capabilities
 * rather than hardcoded role labels, allowing organizations to rename roles, change colors/icons,
 * or reorganize role profiles without a code release.
 */
public enum EcmCapability {

    // --- Group A: Visibility & Access ---
    NODE_VIEW_META(
            CapabilityGroup.ACCESS,
            "Zien (bestaan & metadata)",
            "Ziet dat een map of document bestaat inclusief basismetadata, zonder de inhoud te openen.",
            true, true,
            AccessRight.READ_AS_INT
    ),
    CONTENT_READ(
            CapabilityGroup.ACCESS,
            "Inzien (inhoud openen)",
            "Mag de daadwerkelijke inhoud van documenten bekijken (bijv. in preview of WOPI alleen-lezen).",
            false, true,
            AccessRight.READ_AS_INT | AccessRight.VIEW_CONTENT_AS_INT
    ),
    CONTENT_DOWNLOAD(
            CapabilityGroup.ACCESS,
            "Downloaden / Exporteren",
            "Lokaal opslaan van documenten of exporteren van een map (bijv. als ZIP/pakket).",
            true, true,
            AccessRight.VIEW_CONTENT_AS_INT
    ),
    NODE_SHARE(
            CapabilityGroup.ACCESS,
            "Delen / Permalink",
            "Directe, blijvende link genereren of tijdelijk delen met interne of externe gebruikers.",
            true, true,
            AccessRight.READ_AS_INT
    ),

    // --- Group B: Editing, Versions & Filing ---
    DOC_CHECKOUT_CHECKIN(
            CapabilityGroup.EDIT,
            "Check-out / Check-in",
            "Document exclusief reserveren voor bewerking (lock) en weer vrijgeven als nieuwe versie.",
            false, true,
            AccessRight.WRITE_AS_INT | AccessRight.MINOR_VERSION_AS_INT
    ),
    DOC_VERSION_MANAGE(
            CapabilityGroup.EDIT,
            "Versiebeheer",
            "Beheren van major/minor versies, promoveren, vergelijken of terugzetten (rollback).",
            false, true,
            AccessRight.MINOR_VERSION_AS_INT | AccessRight.MAJOR_VERSION_AS_INT | AccessRight.PUBLISH_AS_INT
    ),
    NODE_MOVE_COPY(
            CapabilityGroup.EDIT,
            "Verplaatsen / Kopiëren",
            "Objecten verplaatsen of dupliceren binnen de mappenstructuur.",
            true, true,
            AccessRight.CREATE_INSTANCE_AS_INT | AccessRight.CREATE_CHILD_AS_INT | AccessRight.LINK_AS_INT | AccessRight.UNLINK_AS_INT
    ),
    DOC_MULTIFILE(
            CapabilityGroup.EDIT,
            "Multi-filing / Unfiling",
            "Eén document aan meerdere mappen koppelen zonder duplicatie of loskoppelen van een map.",
            false, true,
            AccessRight.LINK_AS_INT | AccessRight.UNLINK_AS_INT
    ),
    NODE_TRASH_RESTORE(
            CapabilityGroup.EDIT,
            "Prullenbak / Herstellen",
            "Soft-delete uitvoeren en verwijderde objecten binnen de hersteltermijn terugzetten.",
            true, true,
            AccessRight.DELETE_AS_INT | AccessRight.VIEW_RECOVERABLE_OBJECTS_AS_INT
    ),

    // --- Group C: Structure, Metadata & Enrichment ---
    NODE_RECLASSIFY(
            CapabilityGroup.ENRICH,
            "Herclassificeren",
            "Wijzigen van het document- of foldertype (klasse), waardoor het metadataprofiel verandert.",
            true, true,
            AccessRight.WRITE_AS_INT | AccessRight.CHANGE_STATE_AS_INT
    ),
    NODE_RELATE(
            CapabilityGroup.ENRICH,
            "Relaties leggen",
            "Koppelingen maken tussen objecten (bijv. gerelateerde of samengestelde documenten).",
            true, true,
            AccessRight.WRITE_AS_INT | AccessRight.LINK_AS_INT
    ),
    BULK_METADATA_EDIT(
            CapabilityGroup.ENRICH,
            "Bulk-metadata bewerken",
            "Gelijktijdig bijwerken van eigenschappen op een selectie of alle onderliggende objecten.",
            true, true,
            AccessRight.WRITE_AS_INT
    ),
    DOC_MERGE_SPLIT(
            CapabilityGroup.ENRICH,
            "Samenvoegen / Splitsen",
            "Meerdere bestanden combineren tot één document of pagina's uitsplitsen naar nieuwe documenten.",
            false, true,
            AccessRight.CREATE_INSTANCE_AS_INT | AccessRight.WRITE_AS_INT
    ),
    DOC_RENDITION(
            CapabilityGroup.ENRICH,
            "Rendition & Conversie",
            "Genereren of bekijken van afgeleide formaten (bijv. PDF/A, thumbnail of watermerk).",
            false, true,
            AccessRight.VIEW_CONTENT_AS_INT
    ),

    // --- Group D: Collaboration & Process ---
    DOC_ANNOTATE(
            CapabilityGroup.COLLAB,
            "Annoteren",
            "Opmerkingen, markeringen of stempels op een document toevoegen.",
            false, true,
            AccessRight.WRITE_AS_INT
    ),
    DOC_REDACT(
            CapabilityGroup.COLLAB,
            "Zwartlakken (Woo/AVG)",
            "Permanente of tijdelijke redacties (Woo/AVG) aanbrengen en vrijgeven.",
            false, true,
            AccessRight.WRITE_AS_INT | AccessRight.MAJOR_VERSION_AS_INT
    ),
    NODE_FAVORITE(
            CapabilityGroup.COLLAB,
            "Favorieten / Pinnen",
            "Persoonlijke snelkoppelingen aanmaken (opgeslagen in de App State Store, niet in FileNet).",
            true, true,
            0
    ),
    NODE_SUBSCRIBE(
            CapabilityGroup.COLLAB,
            "Abonneren (Notificaties)",
            "Meldingen ontvangen bij wijzigingen, nieuwe versies of nieuw toegevoegde items.",
            true, true,
            0
    ),
    WORKFLOW_START(
            CapabilityGroup.COLLAB,
            "Workflow / Taak starten",
            "Een proces initiëren (bijv. review, goedkeuring of afhandeling) op een dossier of document.",
            true, true,
            AccessRight.CHANGE_STATE_AS_INT
    ),

    // --- Group E: Governance, Compliance & Audit ---
    ACL_MANAGE(
            CapabilityGroup.GOVERNANCE,
            "Rechten beheren (ACL)",
            "Toegangsrechten instellen, rollen toekennen of rechtenovererving doorbreken/herstellen.",
            true, true,
            AccessRight.READ_ACL_AS_INT | AccessRight.WRITE_ACL_AS_INT
    ),
    RETENTION_MANAGE(
            CapabilityGroup.GOVERNANCE,
            "Bewaartermijn (Retention)",
            "Bewaartermijnen en vernietigingsregels toekennen of berekenen op basis van metadata.",
            true, true,
            AccessRight.MODIFY_RETENTION_AS_INT
    ),
    LEGAL_HOLD_MANAGE(
            CapabilityGroup.GOVERNANCE,
            "Legal Hold (Bewaarslot)",
            "Objecten of volledige mappen tijdelijk bevriezen tegen wijziging of vernietiging.",
            true, true,
            AccessRight.MODIFY_RETENTION_AS_INT | AccessRight.WRITE_ACL_AS_INT
    ),
    AUDIT_READ(
            CapabilityGroup.GOVERNANCE,
            "Audit trail inzien",
            "Raadplegen van de volledige loghistorie (wie heeft wanneer gekeken, gewijzigd of gedownload).",
            true, true,
            AccessRight.READ_ACL_AS_INT
    );

    public enum CapabilityGroup {
        ACCESS("Zichtbaarheid & Toegang", "🔍"),
        EDIT("Bewerken & Versies", "✏️"),
        ENRICH("Structuur & Verrijking", "🧩"),
        COLLAB("Samenwerken & Proces", "🤝"),
        GOVERNANCE("Governance & Compliance", "🛡️");

        private final String label;
        private final String icon;

        CapabilityGroup(String label, String icon) {
            this.label = label;
            this.icon = icon;
        }

        public String label() {
            return label;
        }

        public String icon() {
            return icon;
        }
    }

    private final CapabilityGroup group;
    private final String label;
    private final String description;
    private final boolean appliesToFolder;
    private final boolean appliesToDocument;
    private final int fileNetAccessMask;

    EcmCapability(
            CapabilityGroup group,
            String label,
            String description,
            boolean appliesToFolder,
            boolean appliesToDocument,
            int fileNetAccessMask
    ) {
        this.group = group;
        this.label = label;
        this.description = description;
        this.appliesToFolder = appliesToFolder;
        this.appliesToDocument = appliesToDocument;
        this.fileNetAccessMask = fileNetAccessMask;
    }

    public CapabilityGroup group() {
        return group;
    }

    public String label() {
        return label;
    }

    public String description() {
        return description;
    }

    public boolean appliesToFolder() {
        return appliesToFolder;
    }

    public boolean appliesToDocument() {
        return appliesToDocument;
    }

    public int fileNetAccessMask() {
        return fileNetAccessMask;
    }

    public static EcmCapability parse(String name) {
        return EcmCapability.valueOf(name.trim().toUpperCase(Locale.ROOT));
    }
}
