package nl.ecm.gateway.protocol.webdav.xml;

import java.time.Instant;
import java.util.List;

import nl.ecm.gateway.core.port.DavLock;

/**
 * Writes RFC 4918 {@code <D:lockdiscovery>} XML fragments and {@code LOCK} response bodies.
 */
public final class LockResponseWriter {

    private LockResponseWriter() {
    }

    public static String writeLockResponse(DavLock lock) {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<D:prop xmlns:D=\"DAV:\">\n"
                + "  <D:lockdiscovery>\n"
                + writeActiveLock(lock)
                + "  </D:lockdiscovery>\n"
                + "</D:prop>";
    }

    public static String writeLockDiscoveryFragment(List<DavLock> locks) {
        if (locks == null || locks.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (DavLock lock : locks) {
            sb.append(writeActiveLock(lock));
        }
        return sb.toString();
    }

    private static String writeActiveLock(DavLock lock) {
        long remaining = lock.remainingSeconds(Instant.now());
        String scopeTag = "shared".equalsIgnoreCase(lock.scope()) ? "<D:shared/>" : "<D:exclusive/>";
        return "    <D:activelock>\n"
                + "      <D:locktype><D:write/></D:locktype>\n"
                + "      <D:lockscope>" + scopeTag + "</D:lockscope>\n"
                + "      <D:depth>" + XmlUtil.escape(lock.depth()) + "</D:depth>\n"
                + "      <D:owner>" + XmlUtil.escape(lock.owner()) + "</D:owner>\n"
                + "      <D:timeout>Second-" + remaining + "</D:timeout>\n"
                + "      <D:locktoken><D:href>" + XmlUtil.escape(lock.token()) + "</D:href></D:locktoken>\n"
                + "      <D:lockroot><D:href>" + XmlUtil.escape(lock.path().toHref(false)) + "</D:href></D:lockroot>\n"
                + "    </D:activelock>\n";
    }
}
