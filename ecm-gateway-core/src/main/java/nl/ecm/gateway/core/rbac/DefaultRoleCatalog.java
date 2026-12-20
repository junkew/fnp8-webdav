package nl.ecm.gateway.core.rbac;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Default Separation-of-Duties (SoD) role catalog implementing the 8-role enterprise ECM model:
 * platform roles with zero document content access ({@code administrator}, {@code technical_admin},
 * {@code functional_admin}) cleanly separated from content roles ({@code viewer_meta}, {@code reader},
 * {@code editor}, {@code case_manager}, {@code compliance_officer}).
 */
public final class DefaultRoleCatalog {

    private DefaultRoleCatalog() {
    }

    public static List<RoleDefinition> defaults() {
        return List.of(
                administrator(),
                technicalAdmin(),
                functionalAdmin(),
                viewerMeta(),
                reader(),
                editor(),
                caseManager(),
                complianceOfficer()
        );
    }

    private static RoleDefinition administrator() {
        return new RoleDefinition(
                "administrator",
                "Administrator",
                "ADMIN",
                "⭐",
                "#D97706",
                "Platform- en identiteitsbeheer (Keycloak/AD, globale rollen). Zero-trust: geen toegang tot inhoudelijke mappen of documenten.",
                true,
                Map.of(),
                List.of("CN=GRP_PlatformAdmins,OU=Groups,O=ISVD", "fnp8-admin", "admin"),
                0
        );
    }

    private static RoleDefinition technicalAdmin() {
        return new RoleDefinition(
                "technical_admin",
                "Technisch beheerder",
                "TECH",
                "⚙️",
                "#475569",
                "Infrastructuur, monitoring (Grafana/Loki), bulk-ingest en opslagkoppelingen. Geen toegang tot inhoudelijke mappen of documenten.",
                true,
                Map.of(),
                List.of("CN=GRP_TechBeheer,OU=Groups,O=ISVD", "fnp8-tech-admin"),
                0
        );
    }

    private static RoleDefinition functionalAdmin() {
        EnumMap<EcmCapability, CapabilityScope> caps = new EnumMap<>(EcmCapability.class);
        caps.put(EcmCapability.NODE_VIEW_META, CapabilityScope.FOLDER_ONLY);
        caps.put(EcmCapability.NODE_SHARE, CapabilityScope.FOLDER_ONLY);
        caps.put(EcmCapability.NODE_MOVE_COPY, CapabilityScope.FOLDER_ONLY);
        caps.put(EcmCapability.NODE_TRASH_RESTORE, CapabilityScope.FOLDER_ONLY);
        caps.put(EcmCapability.NODE_RECLASSIFY, CapabilityScope.FOLDER_ONLY);
        caps.put(EcmCapability.NODE_RELATE, CapabilityScope.FOLDER_ONLY);
        caps.put(EcmCapability.BULK_METADATA_EDIT, CapabilityScope.FOLDER_ONLY);
        caps.put(EcmCapability.NODE_FAVORITE, CapabilityScope.FOLDER_ONLY);
        caps.put(EcmCapability.NODE_SUBSCRIBE, CapabilityScope.FOLDER_ONLY);
        caps.put(EcmCapability.ACL_MANAGE, CapabilityScope.FOLDER_ONLY);
        caps.put(EcmCapability.RETENTION_MANAGE, CapabilityScope.FOLDER_ONLY);
        caps.put(EcmCapability.AUDIT_READ, CapabilityScope.FOLDER_ONLY);
        return new RoleDefinition(
                "functional_admin",
                "Functioneel beheerder",
                "FUNC",
                "🗂️",
                "#4F46E5",
                "Beheert mappenstructuur, sjablonen, mapregels en map-ACL's zonder inhoud van documenten te kunnen inzien.",
                true,
                caps,
                List.of("CN=GRP_FunctioneelBeheer,OU=Groups,O=ISVD", "fnp8-func-admin"),
                0
        );
    }

    private static RoleDefinition viewerMeta() {
        EnumMap<EcmCapability, CapabilityScope> caps = new EnumMap<>(EcmCapability.class);
        caps.put(EcmCapability.NODE_VIEW_META, CapabilityScope.BOTH);
        caps.put(EcmCapability.NODE_FAVORITE, CapabilityScope.BOTH);
        caps.put(EcmCapability.NODE_SUBSCRIBE, CapabilityScope.BOTH);
        return new RoleDefinition(
                "viewer_meta",
                "Zoeker (Zien)",
                "ZIEN",
                "👁️",
                "#0284C7",
                "Ziet dat mappen en documenten bestaan + basismetadata, maar mag de inhoud van documenten niet openen of downloaden.",
                false,
                caps,
                List.of("CN=GRP_KCC_Frontoffice,OU=Groups,O=ISVD", "fnp8-meta-viewer"),
                0
        );
    }

    private static RoleDefinition reader() {
        EnumMap<EcmCapability, CapabilityScope> caps = new EnumMap<>(EcmCapability.class);
        caps.put(EcmCapability.NODE_VIEW_META, CapabilityScope.BOTH);
        caps.put(EcmCapability.CONTENT_READ, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.CONTENT_DOWNLOAD, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.NODE_SHARE, CapabilityScope.BOTH);
        caps.put(EcmCapability.DOC_RENDITION, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.NODE_FAVORITE, CapabilityScope.BOTH);
        caps.put(EcmCapability.NODE_SUBSCRIBE, CapabilityScope.BOTH);
        return new RoleDefinition(
                "reader",
                "Lezer (Inzien)",
                "INZIEN",
                "📖",
                "#059669",
                "Mag mappen en documentinhoud inzien, renditions bekijken en (indien toegestaan) downloaden, maar niets wijzigen.",
                false,
                caps,
                List.of("CN=FN_Readers,OU=Groups,O=ISVD", "fnp8-reader"),
                60
        );
    }

    private static RoleDefinition editor() {
        EnumMap<EcmCapability, CapabilityScope> caps = new EnumMap<>(EcmCapability.class);
        caps.put(EcmCapability.NODE_VIEW_META, CapabilityScope.BOTH);
        caps.put(EcmCapability.CONTENT_READ, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.CONTENT_DOWNLOAD, CapabilityScope.BOTH);
        caps.put(EcmCapability.NODE_SHARE, CapabilityScope.BOTH);
        caps.put(EcmCapability.DOC_CHECKOUT_CHECKIN, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.DOC_VERSION_MANAGE, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.NODE_MOVE_COPY, CapabilityScope.BOTH);
        caps.put(EcmCapability.DOC_MULTIFILE, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.NODE_TRASH_RESTORE, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.NODE_RELATE, CapabilityScope.BOTH);
        caps.put(EcmCapability.DOC_MERGE_SPLIT, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.DOC_RENDITION, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.DOC_ANNOTATE, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.NODE_FAVORITE, CapabilityScope.BOTH);
        caps.put(EcmCapability.NODE_SUBSCRIBE, CapabilityScope.BOTH);
        caps.put(EcmCapability.WORKFLOW_START, CapabilityScope.BOTH);
        return new RoleDefinition(
                "editor",
                "Bewerker",
                "BEWERK",
                "✏️",
                "#2563EB",
                "Dagelijks zaakwerk: documenten aanmaken, check-out/check-in, versiebeheer, verplaatsen, annoteren en workflows starten.",
                false,
                caps,
                List.of("CN=FN_Editors,OU=Groups,O=ISVD", "CN=Zaakbehandelaars,OU=Groups,O=ISVD", "fnp8-editor"),
                120
        );
    }

    private static RoleDefinition caseManager() {
        EnumMap<EcmCapability, CapabilityScope> caps = new EnumMap<>(EcmCapability.class);
        for (EcmCapability cap : EcmCapability.values()) {
            if (cap == EcmCapability.RETENTION_MANAGE || cap == EcmCapability.LEGAL_HOLD_MANAGE) {
                continue;
            }
            caps.put(cap, fullScope(cap));
        }
        return new RoleDefinition(
                "case_manager",
                "Dossierregisseur",
                "REGIE",
                "🛡️",
                "#7C3AED",
                "Volledige regie op het dossier: inclusief herclassificeren, bulk-metadata, Woo/AVG zwartlakken, dossier-ACL en audit-inzage.",
                false,
                caps,
                List.of("CN=GRP_Dossierregie,OU=Groups,O=ISVD", "fnp8-case-manager"),
                300
        );
    }

    private static RoleDefinition complianceOfficer() {
        EnumMap<EcmCapability, CapabilityScope> caps = new EnumMap<>(EcmCapability.class);
        caps.put(EcmCapability.NODE_VIEW_META, CapabilityScope.BOTH);
        caps.put(EcmCapability.CONTENT_READ, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.CONTENT_DOWNLOAD, CapabilityScope.BOTH);
        caps.put(EcmCapability.NODE_TRASH_RESTORE, CapabilityScope.BOTH);
        caps.put(EcmCapability.NODE_RECLASSIFY, CapabilityScope.BOTH);
        caps.put(EcmCapability.BULK_METADATA_EDIT, CapabilityScope.BOTH);
        caps.put(EcmCapability.DOC_RENDITION, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.DOC_REDACT, CapabilityScope.DOCUMENT_ONLY);
        caps.put(EcmCapability.NODE_FAVORITE, CapabilityScope.BOTH);
        caps.put(EcmCapability.NODE_SUBSCRIBE, CapabilityScope.BOTH);
        caps.put(EcmCapability.WORKFLOW_START, CapabilityScope.BOTH);
        caps.put(EcmCapability.RETENTION_MANAGE, CapabilityScope.BOTH);
        caps.put(EcmCapability.LEGAL_HOLD_MANAGE, CapabilityScope.BOTH);
        caps.put(EcmCapability.AUDIT_READ, CapabilityScope.BOTH);
        return new RoleDefinition(
                "compliance_officer",
                "Archief & Compliance",
                "COMP",
                "⚖️",
                "#DC2626",
                "Bewaartermijnen (Retention), Legal Hold (bewaarslot), Woo/AVG zwartlakken en volledige Audit Trail — zonder reguliere inhoudsbewerking.",
                false,
                caps,
                List.of("CN=GRP_Compliance,OU=Groups,O=ISVD", "CN=GRP_BulkExport,OU=Groups,O=ISVD", "fnp8-compliance"),
                600
        );
    }

    private static CapabilityScope fullScope(EcmCapability cap) {
        if (cap.appliesToFolder() && cap.appliesToDocument()) {
            return CapabilityScope.BOTH;
        }
        return cap.appliesToFolder() ? CapabilityScope.FOLDER_ONLY : CapabilityScope.DOCUMENT_ONLY;
    }
}
