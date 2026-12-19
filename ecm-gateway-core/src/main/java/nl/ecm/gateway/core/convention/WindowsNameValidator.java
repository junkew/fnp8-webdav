package nl.ecm.gateway.core.convention;

import java.util.Locale;
import java.util.Set;

import nl.ecm.gateway.core.domain.DavException;

/**
 * Enforces Windows Explorer / NTFS naming rules on folder and file names so every resource
 * created via WebDAV or the Web UI stays 100% compatible with Windows File Explorer.
 */
public final class WindowsNameValidator {

    private static final String FORBIDDEN_CHARS = "\\/:*?\"<>|";

    private static final Set<String> RESERVED_NAMES = Set.of(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    );

    private WindowsNameValidator() {
    }

    public static void validateSegment(String name, boolean isCollection) {
        String kind = isCollection ? "mapnaam" : "bestandsnaam";
        if (name == null || name.isBlank()) {
            throw DavException.badRequest("Ongeldige " + kind + ": naam mag niet leeg zijn.");
        }
        if (name.length() > 255) {
            throw DavException.badRequest("Ongeldige " + kind + " '" + name + "': maximaal 255 tekens toegestaan in Windows.");
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 32) {
                throw DavException.badRequest(
                        "Ongeldige " + kind + " '" + name + "': stuurtekens zijn niet toegestaan in Windows Verkenner."
                );
            }
            if (FORBIDDEN_CHARS.indexOf(c) >= 0) {
                String hint = c == ':'
                        ? " Gebruik '@' of '[...]' in plaats van ':' (bijv. '@structuur MapNaam' of '@vertrouwelijk Bestand.pdf')."
                        : "";
                throw DavException.badRequest(
                        "Ongeldige " + kind + " '" + name + "': het teken '" + c
                                + "' is niet toegestaan in Windows Verkenner (verboden: \\ / : * ? \" < > |)." + hint
                );
            }
        }
        if (name.endsWith(" ") || name.endsWith(".")) {
            throw DavException.badRequest(
                    "Ongeldige " + kind + " '" + name + "': mag in Windows Verkenner niet eindigen op een spatie of punt."
            );
        }
        int dot = name.indexOf('.');
        String baseName = (dot >= 0 ? name.substring(0, dot) : name).toUpperCase(Locale.ROOT);
        if (RESERVED_NAMES.contains(baseName)) {
            throw DavException.badRequest(
                    "Ongeldige " + kind + " '" + name + "': '" + baseName + "' is een gereserveerde Windows-naam."
            );
        }
    }
}
