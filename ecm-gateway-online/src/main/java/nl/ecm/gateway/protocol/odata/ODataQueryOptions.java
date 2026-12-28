package nl.ecm.gateway.protocol.odata;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import io.vertx.ext.web.RoutingContext;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPropertyName;

/**
 * Parses and applies OASIS OData v4 system query options ({@code $select}, {@code $filter},
 * {@code $orderby}, {@code $top}, {@code $skip}, {@code $skiptoken}, {@code $expand},
 * {@code $count}, {@code $search}) across Microsoft Graph ({@code /graph/v1.0/*}), SharePoint
 * compatibility ({@code /_api/web/*}), and the gateway's own REST/JSON API ({@code /api/v1/*}).
 */
public record ODataQueryOptions(
        Set<String> select,
        String filter,
        List<OrderClause> orderBy,
        int top,
        int skip,
        Set<String> expand,
        boolean count,
        String search
) {

    public record OrderClause(String field, boolean descending) {
    }

    public static ODataQueryOptions fromRoutingContext(RoutingContext ctx, int defaultTop, int maxTop) {
        return parse(name -> ctx.request().getParam(name), defaultTop, maxTop);
    }

    public static ODataQueryOptions fromMap(Map<String, String> params, int defaultTop, int maxTop) {
        return parse(params::get, defaultTop, maxTop);
    }

    @FunctionalInterface
    public interface ParamLookup {
        String get(String name);
    }

    public static ODataQueryOptions parse(ParamLookup lookup, int defaultTop, int maxTop) {
        Set<String> select = parseCsvSet(lookup.get("$select"));
        String filter = trimOrNull(lookup.get("$filter"));
        List<OrderClause> orderBy = parseOrderBy(lookup.get("$orderby"));

        int effectiveMax = Math.max(1, maxTop);
        int top = parseNonNegativeInt(
                firstNonBlank(lookup.get("$top"), lookup.get("limit")),
                Math.min(defaultTop, effectiveMax),
                1,
                effectiveMax,
                "$top"
        );
        int skip = parseNonNegativeInt(
                firstNonBlank(lookup.get("$skiptoken"), lookup.get("$skip"), lookup.get("offset")),
                0,
                0,
                100_000,
                "$skip"
        );
        Set<String> expand = parseCsvSet(lookup.get("$expand"));
        boolean count = "true".equalsIgnoreCase(trimOrNull(lookup.get("$count")));
        String search = stripQuotes(trimOrNull(lookup.get("$search")));
        return new ODataQueryOptions(
                Set.copyOf(select),
                filter,
                List.copyOf(orderBy),
                top,
                skip,
                Set.copyOf(expand),
                count,
                search
        );
    }

    public boolean hasSelect() {
        return !select.isEmpty();
    }

    public boolean hasExpand(String relation) {
        if (relation == null || expand.isEmpty()) {
            return false;
        }
        String needle = relation.toLowerCase(Locale.ROOT);
        for (String e : expand) {
            String base = e.toLowerCase(Locale.ROOT);
            int paren = base.indexOf('(');
            if (paren > 0) {
                base = base.substring(0, paren).trim();
            }
            if (base.equals(needle)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Applies {@code $filter} and {@code $orderby} to a list of {@link DavNode} items without mutating
     * the input list. Pagination ({@code $skip}/{@code $top}) is applied separately so callers can
     * compute {@code @odata.count} and {@code @odata.nextLink} accurately.
     */
    public List<DavNode> filterAndSort(List<DavNode> nodes) {
        List<DavNode> working = new ArrayList<>(nodes.size());
        ODataFilterEvaluator.FilterExpr expr = (filter == null || filter.isBlank())
                ? null
                : ODataFilterEvaluator.parse(filter);
        for (DavNode node : nodes) {
            if (expr == null || expr.matches(node)) {
                working.add(node);
            }
        }
        if (!orderBy.isEmpty()) {
            Comparator<DavNode> cmp = null;
            for (OrderClause clause : orderBy) {
                Comparator<DavNode> next = comparatorFor(clause.field());
                if (clause.descending()) {
                    next = next.reversed();
                }
                cmp = (cmp == null) ? next : cmp.thenComparing(next);
            }
            if (cmp != null) {
                working.sort(cmp);
            }
        }
        return working;
    }

    public List<DavNode> paginate(List<DavNode> filteredAndSorted) {
        if (skip >= filteredAndSorted.size()) {
            return List.of();
        }
        int end = Math.min(filteredAndSorted.size(), skip + top);
        return filteredAndSorted.subList(skip, end);
    }

    private static Comparator<DavNode> comparatorFor(String rawField) {
        String f = rawField == null ? "name" : rawField.trim().toLowerCase(Locale.ROOT);
        if (f.startsWith("fields/")) {
            String propName = rawField.trim().substring("fields/".length());
            return Comparator.comparing(n -> customProp(n, propName), String.CASE_INSENSITIVE_ORDER);
        }
        return switch (f) {
            case "id", "uniqueid" -> Comparator.comparing(n -> safe(n.id()), String.CASE_INSENSITIVE_ORDER);
            case "size", "length", "contentlength" -> Comparator.comparingLong(
                    n -> n instanceof DavDocument d ? d.contentLength() : 0L);
            case "createddatetime", "timecreated", "createdat" -> Comparator.comparing(
                    n -> n.createdAt() == null ? java.time.Instant.EPOCH : n.createdAt());
            case "lastmodifieddatetime", "timelastmodified", "lastmodifiedat" -> Comparator.comparing(
                    n -> n.lastModifiedAt() == null ? java.time.Instant.EPOCH : n.lastModifiedAt());
            case "path", "serverrelativeurl" -> Comparator.comparing(
                    n -> n.path().value(), String.CASE_INSENSITIVE_ORDER);
            case "name", "displayname" -> Comparator.comparing(
                    n -> safe(n.displayName()), String.CASE_INSENSITIVE_ORDER);
            default -> Comparator.comparing(n -> customProp(n, rawField), String.CASE_INSENSITIVE_ORDER);
        };
    }

    private static String customProp(DavNode node, String localName) {
        if (node.customProperties() == null || localName == null) {
            return "";
        }
        for (Map.Entry<DavPropertyName, String> e : node.customProperties().entrySet()) {
            if (e.getKey() != null && localName.equalsIgnoreCase(e.getKey().localName())) {
                return e.getValue() == null ? "" : e.getValue();
            }
        }
        return "";
    }

    private static List<OrderClause> parseOrderBy(String raw) {
        String trimmed = trimOrNull(raw);
        if (trimmed == null) {
            return List.of();
        }
        List<OrderClause> clauses = new ArrayList<>();
        for (String part : trimmed.split(",")) {
            String item = part.trim();
            if (item.isEmpty()) {
                continue;
            }
            String[] tokens = item.split("\\s+");
            String field = tokens[0].trim();
            boolean desc = tokens.length > 1 && "desc".equalsIgnoreCase(tokens[1].trim());
            clauses.add(new OrderClause(field, desc));
        }
        return clauses;
    }

    private static Set<String> parseCsvSet(String raw) {
        String trimmed = trimOrNull(raw);
        if (trimmed == null) {
            return Set.of();
        }
        Set<String> out = new LinkedHashSet<>();
        for (String part : trimmed.split(",")) {
            String item = part.trim();
            if (!item.isEmpty()) {
                out.add(item);
            }
        }
        return out;
    }

    private static int parseNonNegativeInt(String raw, int defaultVal, int min, int max, String paramName) {
        String trimmed = trimOrNull(raw);
        if (trimmed == null) {
            return defaultVal;
        }
        try {
            int val = Integer.parseInt(trimmed);
            if (val < min) {
                throw DavException.badRequest("Invalid OData parameter " + paramName + ": must be >= " + min);
            }
            return Math.min(val, max);
        } catch (NumberFormatException e) {
            throw DavException.badRequest("Invalid integer for OData parameter " + paramName);
        }
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return null;
    }

    private static String trimOrNull(String raw) {
        if (raw == null) {
            return null;
        }
        String t = raw.trim();
        return t.isEmpty() ? null : t;
    }

    private static String stripQuotes(String s) {
        if (s != null && s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"")) {
            return s.substring(1, s.length() - 1).trim();
        }
        return s;
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }
}
