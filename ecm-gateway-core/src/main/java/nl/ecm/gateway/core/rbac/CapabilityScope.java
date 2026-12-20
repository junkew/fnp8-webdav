package nl.ecm.gateway.core.rbac;

import java.util.Locale;

/**
 * Target applicability scope for a capability within a {@link RoleDefinition}.
 */
public enum CapabilityScope {
    NONE,
    FOLDER_ONLY,
    DOCUMENT_ONLY,
    BOTH;

    public boolean includesFolder() {
        return this == FOLDER_ONLY || this == BOTH;
    }

    public boolean includesDocument() {
        return this == DOCUMENT_ONLY || this == BOTH;
    }

    public static CapabilityScope parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return NONE;
        }
        return CapabilityScope.valueOf(raw.trim().toUpperCase(Locale.ROOT));
    }
}
