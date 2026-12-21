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
            EnforcementLayer.FILENET_NATIVE,
            "Eigenschappen zien",
            "Ziet dat een map of document bestaat inclusief metadata, zonder de inhoud te openen.",
            true, true,
            AccessRight.READ_AS_INT,
            "READ"
    ),
    CONTENT_READ(
            CapabilityGroup.ACCESS,
            EnforcementLayer.FILENET_NATIVE,
            "Inhoud bekijken",
            "Mag de daadwerkelijke binaire inhoud van documenten openen (preview/lezen).",
            false, true,
            AccessRight.READ_AS_INT | AccessRight.VIEW_CONTENT_AS_INT,
            "READ + VIEW_CONTENT"
    ),
    CONTENT_DOWNLOAD(
            CapabilityGroup.ACCESS,
            EnforcementLayer.GATEWAY_POLICY,
            "Downloaden / Exporteren",
            "Gateway-policy bovenop VIEW_CONTENT: lokaal opslaan of exporteren (DLP-begrensbaar).",
            true, true,
            AccessRight.VIEW_CONTENT_AS_INT,
            "Gateway-policy (op VIEW_CONTENT)"
    ),
    NODE_SHARE(
            CapabilityGroup.ACCESS,
            EnforcementLayer.GATEWAY_POLICY,
            "Delen / Permalink",
            "Gateway-policy: directe link genereren of tijdelijk delen.",
            true, true,
            AccessRight.READ_AS_INT,
            "Gateway-policy (op READ)"
    ),

    // --- Group B: Editing, Versions & Filing ---
    DOC_CHECKOUT_CHECKIN(
            CapabilityGroup.EDIT,
            EnforcementLayer.FILENET_NATIVE,
            "Conceptversies (Minor / Check-out)",
            "Document reserveren (lock/checkout) en nieuwe conceptversies (minor) opslaan.",
            false, true,
            AccessRight.WRITE_AS_INT | AccessRight.MINOR_VERSION_AS_INT,
            "WRITE + MINOR_VERSION"
    ),
    DOC_VERSION_MANAGE(
            CapabilityGroup.EDIT,
            EnforcementLayer.FILENET_NATIVE,
            "Definitieve versies (Major / Publiceren)",
            "Definitieve (major) versies inchecken, promoveren of publiceren.",
            false, true,
            AccessRight.MINOR_VERSION_AS_INT | AccessRight.MAJOR_VERSION_AS_INT | AccessRight.PUBLISH_AS_INT,
            "MINOR_VERSION + MAJOR_VERSION + PUBLISH"
    ),
    NODE_MOVE_COPY(
            CapabilityGroup.EDIT,
            EnforcementLayer.FILENET_NATIVE,
            "Mappen aanmaken & verplaatsen",
            "Submappen aanmaken en objecten verplaatsen of aanmaken in de mappenstructuur.",
            true, true,
            AccessRight.CREATE_INSTANCE_AS_INT | AccessRight.CREATE_CHILD_AS_INT | AccessRight.LINK_AS_INT | AccessRight.UNLINK_AS_INT,
            "CREATE_CHILD + CREATE_INSTANCE + LINK + UNLINK"
    ),
    DOC_MULTIFILE(
            CapabilityGroup.EDIT,
            EnforcementLayer.FILENET_NATIVE,
            "In/uit mappen koppelen (Filing)",
            "Documenten aan mappen koppelen (filing) of loskoppelen (unfiling).",
            true, true,
            AccessRight.LINK_AS_INT | AccessRight.UNLINK_AS_INT,
            "LINK + UNLINK"
    ),
    NODE_TRASH_RESTORE(
            CapabilityGroup.EDIT,
            EnforcementLayer.FILENET_NATIVE,
            "Verwijderen (Delete / Prullenbak)",
            "Mappen of documenten verwijderen en herstelbare objecten beheren.",
            true, true,
            AccessRight.DELETE_AS_INT | AccessRight.VIEW_RECOVERABLE_OBJECTS_AS_INT,
            "DELETE + VIEW_RECOVERABLE_OBJECTS"
    ),

    // --- Group C: Structure, Metadata & Enrichment ---
    NODE_RECLASSIFY(
            CapabilityGroup.ENRICH,
            EnforcementLayer.GATEWAY_POLICY,
            "Herclassificeren",
            "Gateway-policy: wijzigen van het document- of foldertype (klasse).",
            true, true,
            AccessRight.WRITE_AS_INT | AccessRight.CHANGE_STATE_AS_INT,
            "Gateway-policy (WRITE + CHANGE_STATE)"
    ),
    NODE_RELATE(
            CapabilityGroup.ENRICH,
            EnforcementLayer.GATEWAY_POLICY,
            "Relaties leggen",
            "Gateway-policy: koppelingen leggen tussen objecten.",
            true, true,
            AccessRight.WRITE_AS_INT | AccessRight.LINK_AS_INT,
            "Gateway-policy (WRITE + LINK)"
    ),
    BULK_METADATA_EDIT(
            CapabilityGroup.ENRICH,
            EnforcementLayer.FILENET_NATIVE,
            "Eigenschappen wijzigen (Write)",
            "Metadata en eigenschappen van mappen of documenten aanpassen.",
            true, true,
            AccessRight.WRITE_AS_INT,
            "WRITE"
    ),
    DOC_MERGE_SPLIT(
            CapabilityGroup.ENRICH,
            EnforcementLayer.GATEWAY_POLICY,
            "Samenvoegen / Splitsen",
            "Gateway-policy: bestanden samenvoegen of uitsplitsen.",
            false, true,
            AccessRight.CREATE_INSTANCE_AS_INT | AccessRight.WRITE_AS_INT,
            "Gateway-policy (CREATE_INSTANCE + WRITE)"
    ),
    DOC_RENDITION(
            CapabilityGroup.ENRICH,
            EnforcementLayer.GATEWAY_POLICY,
            "Rendition & Conversie",
            "Gateway-policy: afgeleide formaten (PDF/A, thumbnails) genereren of bekijken.",
            false, true,
            AccessRight.VIEW_CONTENT_AS_INT,
            "Gateway-policy (op VIEW_CONTENT)"
    ),

    // --- Group D: Collaboration & Process ---
    DOC_ANNOTATE(
            CapabilityGroup.COLLAB,
            EnforcementLayer.GATEWAY_POLICY,
            "Annoteren",
            "Gateway-policy: opmerkingen of markeringen op een document toevoegen.",
            false, true,
            AccessRight.WRITE_AS_INT,
            "Gateway-policy (op WRITE)"
    ),
    DOC_REDACT(
            CapabilityGroup.COLLAB,
            EnforcementLayer.GATEWAY_POLICY,
            "Zwartlakken (Woo/AVG)",
            "Gateway-policy: redacties (Woo/AVG) aanbrengen en als nieuwe versie vrijgeven.",
            false, true,
            AccessRight.WRITE_AS_INT | AccessRight.MAJOR_VERSION_AS_INT,
            "Gateway-policy (WRITE + MAJOR_VERSION)"
    ),
    NODE_FAVORITE(
            CapabilityGroup.COLLAB,
            EnforcementLayer.GATEWAY_POLICY,
            "Favorieten / Pinnen",
            "App State (niet in FileNet ACL): persoonlijke snelkoppelingen bewaren.",
            true, true,
            0,
            "Alleen App State (0x0)"
    ),
    NODE_SUBSCRIBE(
            CapabilityGroup.COLLAB,
            EnforcementLayer.GATEWAY_POLICY,
            "Abonneren (Notificaties)",
            "App State (niet in FileNet ACL): meldingen ontvangen bij wijzigingen.",
            true, true,
            0,
            "Alleen App State (0x0)"
    ),
    WORKFLOW_START(
            CapabilityGroup.COLLAB,
            EnforcementLayer.FILENET_NATIVE,
            "Status / Levenscyclus wijzigen",
            "Levenscyclus-status wijzigen of proces/workflow starten op een object.",
            true, true,
            AccessRight.CHANGE_STATE_AS_INT,
            "CHANGE_STATE"
    ),

    // --- Group E: Governance, Compliance & Audit ---
    ACL_MANAGE(
            CapabilityGroup.GOVERNANCE,
            EnforcementLayer.FILENET_NATIVE,
            "Rechten & eigenaar beheren (ACL)",
            "Toegangsrechten instellen, eigenaar wijzigen en overerving doorbreken/herstellen.",
            true, true,
            AccessRight.READ_ACL_AS_INT | AccessRight.WRITE_ACL_AS_INT | AccessRight.WRITE_OWNER_AS_INT,
            "READ_ACL + WRITE_ACL + WRITE_OWNER"
    ),
    RETENTION_MANAGE(
            CapabilityGroup.GOVERNANCE,
            EnforcementLayer.FILENET_NATIVE,
            "Bewaartermijn / Retention",
            "Bewaartermijnen en vernietigingsregels toekennen of aanpassen in FileNet.",
            true, true,
            AccessRight.MODIFY_RETENTION_AS_INT,
            "MODIFY_RETENTION"
    ),
    LEGAL_HOLD_MANAGE(
            CapabilityGroup.GOVERNANCE,
            EnforcementLayer.GATEWAY_POLICY,
            "Legal Hold (Bewaarslot)",
            "Gateway-policy: objecten bevriezen tegen wijziging of vernietiging.",
            true, true,
            AccessRight.MODIFY_RETENTION_AS_INT | AccessRight.WRITE_ACL_AS_INT,
            "Gateway-policy (MODIFY_RETENTION + WRITE_ACL)"
    ),
    AUDIT_READ(
            CapabilityGroup.GOVERNANCE,
            EnforcementLayer.FILENET_NATIVE,
            "Rechten & Audit inzien",
            "Toegangsrechten (ACL) en loghistorie raadplegen zonder rechten te wijzigen.",
            true, true,
            AccessRight.READ_ACL_AS_INT,
            "READ_ACL"
    );

    public enum EnforcementLayer {
        FILENET_NATIVE("FileNet CPE (Bron van waarheid)"),
        GATEWAY_POLICY("Gateway-laag (Bovenop FileNet)");

        private final String label;

        EnforcementLayer(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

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
    private final EnforcementLayer layer;
    private final String label;
    private final String description;
    private final boolean appliesToFolder;
    private final boolean appliesToDocument;
    private final int fileNetAccessMask;
    private final String fileNetRightsSummary;

    EcmCapability(
            CapabilityGroup group,
            EnforcementLayer layer,
            String label,
            String description,
            boolean appliesToFolder,
            boolean appliesToDocument,
            int fileNetAccessMask,
            String fileNetRightsSummary
    ) {
        this.group = group;
        this.layer = layer;
        this.label = label;
        this.description = description;
        this.appliesToFolder = appliesToFolder;
        this.appliesToDocument = appliesToDocument;
        this.fileNetAccessMask = fileNetAccessMask;
        this.fileNetRightsSummary = fileNetRightsSummary;
    }

    public CapabilityGroup group() {
        return group;
    }

    public EnforcementLayer layer() {
        return layer;
    }

    public boolean isFileNetNative() {
        return layer == EnforcementLayer.FILENET_NATIVE;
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

    public String fileNetRightsSummary() {
        return fileNetRightsSummary;
    }

    public static EcmCapability parse(String name) {
        return EcmCapability.valueOf(name.trim().toUpperCase(Locale.ROOT));
    }
}
