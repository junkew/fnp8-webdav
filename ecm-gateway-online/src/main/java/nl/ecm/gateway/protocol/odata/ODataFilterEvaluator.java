package nl.ecm.gateway.protocol.odata;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPropertyName;

/**
 * Safe, zero-eval recursive-descent OASIS OData v4 (and SharePoint OData v3 {@code substringof})
 * {@code $filter} expression parser &amp; evaluator for {@link DavNode} collections.
 *
 * <p>Supports boolean combinators ({@code and}, {@code or}, {@code not}, parentheses), comparison
 * operators ({@code eq}, {@code ne}, {@code gt}, {@code ge}, {@code lt}, {@code le}), and standard
 * string functions ({@code startswith}, {@code endswith}, {@code contains}, {@code substringof},
 * {@code tolower}, {@code toupper}). Bounded token count and nesting depth prevent DoS abuse.
 */
public final class ODataFilterEvaluator {

    private static final int MAX_TOKENS = 64;
    private static final int MAX_DEPTH = 8;

    private ODataFilterEvaluator() {
    }

    @FunctionalInterface
    public interface FilterExpr {
        boolean matches(DavNode node);
    }

    public static FilterExpr parse(String rawFilter) {
        if (rawFilter == null || rawFilter.isBlank()) {
            return node -> true;
        }
        List<Token> tokens = tokenize(rawFilter);
        Parser parser = new Parser(tokens);
        FilterExpr expr = parser.parseOr(0);
        if (!parser.isAtEnd()) {
            throw DavException.badRequest("Unexpected token in $filter: " + parser.peek().value());
        }
        return expr;
    }

    private enum TokenType {
        IDENT, STRING, NUMBER, LPAREN, RPAREN, COMMA
    }

    private record Token(TokenType type, String value) {
    }

    private static List<Token> tokenize(String input) {
        List<Token> tokens = new ArrayList<>();
        int i = 0;
        int len = input.length();
        while (i < len) {
            char c = input.charAt(i);
            if (Character.isWhitespace(c)) {
                i++;
                continue;
            }
            if (tokens.size() >= MAX_TOKENS) {
                throw DavException.badRequest("OData $filter exceeds maximum complexity of " + MAX_TOKENS + " tokens");
            }
            if (c == '(') {
                tokens.add(new Token(TokenType.LPAREN, "("));
                i++;
            } else if (c == ')') {
                tokens.add(new Token(TokenType.RPAREN, ")"));
                i++;
            } else if (c == ',') {
                tokens.add(new Token(TokenType.COMMA, ","));
                i++;
            } else if (c == '\'') {
                StringBuilder sb = new StringBuilder();
                i++;
                boolean closed = false;
                while (i < len) {
                    char sc = input.charAt(i);
                    if (sc == '\'') {
                        if (i + 1 < len && input.charAt(i + 1) == '\'') {
                            sb.append('\'');
                            i += 2;
                        } else {
                            closed = true;
                            i++;
                            break;
                        }
                    } else {
                        sb.append(sc);
                        i++;
                    }
                }
                if (!closed) {
                    throw DavException.badRequest("Unterminated string literal in $filter");
                }
                tokens.add(new Token(TokenType.STRING, sb.toString()));
            } else if (Character.isDigit(c) || (c == '-' && i + 1 < len && Character.isDigit(input.charAt(i + 1)))) {
                int start = i;
                i++;
                while (i < len && isValueChar(input.charAt(i))) {
                    i++;
                }
                String raw = input.substring(start, i);
                // ISO-8601 datetime literals (e.g. 2026-01-01T00:00:00Z) stay as IDENT/STRING values
                if (raw.contains("T") || raw.contains(":")) {
                    tokens.add(new Token(TokenType.STRING, raw));
                } else {
                    tokens.add(new Token(TokenType.NUMBER, raw));
                }
            } else if (isIdentStart(c)) {
                int start = i;
                i++;
                while (i < len && isIdentPart(input.charAt(i))) {
                    i++;
                }
                tokens.add(new Token(TokenType.IDENT, input.substring(start, i)));
            } else {
                throw DavException.badRequest("Unsupported character in $filter: '" + c + "'");
            }
        }
        return tokens;
    }

    private static boolean isIdentStart(char c) {
        return Character.isLetter(c) || c == '_' || c == '@';
    }

    private static boolean isIdentPart(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '/' || c == '.' || c == '-';
    }

    private static boolean isValueChar(char c) {
        return Character.isLetterOrDigit(c) || c == '-' || c == ':' || c == '.' || c == '+' || c == 'Z';
    }

    @FunctionalInterface
    private interface ValueExpr {
        Object eval(DavNode node);
    }

    private static final class Parser {
        private final List<Token> tokens;
        private int pos;

        Parser(List<Token> tokens) {
            this.tokens = tokens;
        }

        boolean isAtEnd() {
            return pos >= tokens.size();
        }

        Token peek() {
            return tokens.get(pos);
        }

        Token next() {
            return tokens.get(pos++);
        }

        boolean matchKeyword(String kw) {
            if (!isAtEnd() && peek().type() == TokenType.IDENT && peek().value().equalsIgnoreCase(kw)) {
                pos++;
                return true;
            }
            return false;
        }

        void expect(TokenType type) {
            if (isAtEnd() || peek().type() != type) {
                throw DavException.badRequest("Expected " + type + " in $filter");
            }
            pos++;
        }

        FilterExpr parseOr(int depth) {
            checkDepth(depth);
            FilterExpr left = parseAnd(depth + 1);
            while (matchKeyword("or")) {
                FilterExpr right = parseAnd(depth + 1);
                FilterExpr l = left;
                left = node -> l.matches(node) || right.matches(node);
            }
            return left;
        }

        FilterExpr parseAnd(int depth) {
            checkDepth(depth);
            FilterExpr left = parseNot(depth + 1);
            while (matchKeyword("and")) {
                FilterExpr right = parseNot(depth + 1);
                FilterExpr l = left;
                left = node -> l.matches(node) && right.matches(node);
            }
            return left;
        }

        FilterExpr parseNot(int depth) {
            checkDepth(depth);
            if (matchKeyword("not")) {
                FilterExpr inner = parseNot(depth + 1);
                return node -> !inner.matches(node);
            }
            if (!isAtEnd() && peek().type() == TokenType.LPAREN) {
                next();
                FilterExpr inner = parseOr(depth + 1);
                expect(TokenType.RPAREN);
                return inner;
            }
            return parseComparison(depth + 1);
        }

        FilterExpr parseComparison(int depth) {
            checkDepth(depth);
            ValueExpr left = parseValue(depth + 1);
            if (isAtEnd() || peek().type() != TokenType.IDENT) {
                return node -> Boolean.TRUE.equals(left.eval(node));
            }
            String op = peek().value().toLowerCase(Locale.ROOT);
            if (!isComparisonOp(op)) {
                return node -> Boolean.TRUE.equals(left.eval(node));
            }
            next();
            ValueExpr right = parseValue(depth + 1);
            return node -> evaluateComparison(op, left.eval(node), right.eval(node));
        }

        ValueExpr parseValue(int depth) {
            checkDepth(depth);
            if (isAtEnd()) {
                throw DavException.badRequest("Unexpected end of $filter expression");
            }
            Token tok = next();
            return switch (tok.type()) {
                case STRING -> node -> tok.value();
                case NUMBER -> {
                    Double num = parseDouble(tok.value());
                    yield node -> num;
                }
                case IDENT -> parseIdentifierOrFunction(tok.value(), depth);
                default -> throw DavException.badRequest("Unexpected token in $filter: " + tok.value());
            };
        }

        ValueExpr parseIdentifierOrFunction(String ident, int depth) {
            String lower = ident.toLowerCase(Locale.ROOT);
            if ("true".equals(lower)) {
                return node -> Boolean.TRUE;
            }
            if ("false".equals(lower)) {
                return node -> Boolean.FALSE;
            }
            if ("null".equals(lower)) {
                return node -> null;
            }
            // SharePoint OData v3 datetime'2026-01-01T00:00:00Z' literal support
            if (("datetime".equals(lower) || "datetimeoffset".equals(lower))
                    && !isAtEnd() && peek().type() == TokenType.STRING) {
                String rawDt = next().value();
                return node -> rawDt;
            }
            if (!isAtEnd() && peek().type() == TokenType.LPAREN) {
                next(); // '('
                return parseFunctionCall(lower, depth);
            }
            return node -> resolveField(node, ident);
        }

        ValueExpr parseFunctionCall(String fn, int depth) {
            List<ValueExpr> args = new ArrayList<>();
            if (!isAtEnd() && peek().type() != TokenType.RPAREN) {
                args.add(parseValue(depth + 1));
                while (!isAtEnd() && peek().type() == TokenType.COMMA) {
                    next();
                    args.add(parseValue(depth + 1));
                }
            }
            expect(TokenType.RPAREN);
            return switch (fn) {
                case "startswith" -> {
                    requireArgs(fn, args, 2);
                    yield node -> strVal(args.get(0).eval(node)).toLowerCase(Locale.ROOT)
                            .startsWith(strVal(args.get(1).eval(node)).toLowerCase(Locale.ROOT));
                }
                case "endswith" -> {
                    requireArgs(fn, args, 2);
                    yield node -> strVal(args.get(0).eval(node)).toLowerCase(Locale.ROOT)
                            .endsWith(strVal(args.get(1).eval(node)).toLowerCase(Locale.ROOT));
                }
                case "contains" -> {
                    requireArgs(fn, args, 2);
                    yield node -> strVal(args.get(0).eval(node)).toLowerCase(Locale.ROOT)
                            .contains(strVal(args.get(1).eval(node)).toLowerCase(Locale.ROOT));
                }
                // SharePoint 2013/2016 OData v3 reverses argument order: substringof('needle', Field)
                case "substringof" -> {
                    requireArgs(fn, args, 2);
                    yield node -> strVal(args.get(1).eval(node)).toLowerCase(Locale.ROOT)
                            .contains(strVal(args.get(0).eval(node)).toLowerCase(Locale.ROOT));
                }
                case "tolower" -> {
                    requireArgs(fn, args, 1);
                    yield node -> strVal(args.get(0).eval(node)).toLowerCase(Locale.ROOT);
                }
                case "toupper" -> {
                    requireArgs(fn, args, 1);
                    yield node -> strVal(args.get(0).eval(node)).toUpperCase(Locale.ROOT);
                }
                default -> throw DavException.badRequest("Unsupported OData $filter function: " + fn);
            };
        }

        private static void requireArgs(String fn, List<ValueExpr> args, int expected) {
            if (args.size() != expected) {
                throw DavException.badRequest("OData function " + fn + " requires " + expected + " argument(s)");
            }
        }

        private static void checkDepth(int depth) {
            if (depth > MAX_DEPTH) {
                throw DavException.badRequest("OData $filter nesting exceeds maximum depth of " + MAX_DEPTH);
            }
        }
    }

    private static boolean isComparisonOp(String op) {
        return "eq".equals(op) || "ne".equals(op)
                || "gt".equals(op) || "ge".equals(op)
                || "lt".equals(op) || "le".equals(op);
    }

    private static Object resolveField(DavNode node, String field) {
        String f = field.trim().toLowerCase(Locale.ROOT);
        if (f.startsWith("fields/") || f.startsWith("listitem/fields/")) {
            String propName = field.substring(field.lastIndexOf('/') + 1);
            return findCustomProperty(node, propName);
        }
        return switch (f) {
            case "id", "uniqueid" -> node.id();
            case "name", "displayname" -> node.displayName();
            case "path", "serverrelativeurl" -> node.path().value();
            case "size", "length", "contentlength" -> node instanceof DavDocument d ? (double) d.contentLength() : 0.0d;
            case "createddatetime", "timecreated", "createdat" -> node.createdAt();
            case "lastmodifieddatetime", "timelastmodified", "lastmodifiedat" -> node.lastModifiedAt();
            case "mimetype", "file/mimetype", "contenttype" -> node instanceof DavDocument d ? d.contentType() : null;
            case "file" -> node.isCollection() ? null : Boolean.TRUE;
            case "folder" -> node.isCollection() ? Boolean.TRUE : null;
            case "collection", "iscollection" -> node.isCollection();
            case "versionlabel", "uiversionlabel" -> node instanceof DavDocument d ? d.versionLabel() : null;
            case "checkedout" -> node instanceof DavDocument d && d.checkedOut();
            default -> findCustomProperty(node, field);
        };
    }

    private static String findCustomProperty(DavNode node, String localName) {
        if (node.customProperties() == null) {
            return null;
        }
        for (Map.Entry<DavPropertyName, String> e : node.customProperties().entrySet()) {
            if (e.getKey() != null && localName.equalsIgnoreCase(e.getKey().localName())) {
                return e.getValue();
            }
        }
        return null;
    }

    private static boolean evaluateComparison(String op, Object left, Object right) {
        if (left == null || right == null) {
            return switch (op) {
                case "eq" -> Objects.equals(left, right);
                case "ne" -> !Objects.equals(left, right);
                default -> false;
            };
        }
        if (left instanceof Instant li) {
            Instant ri = toInstant(right);
            if (ri != null) {
                return compareResult(op, li.compareTo(ri));
            }
        }
        if (left instanceof Number || right instanceof Number) {
            Double ld = toDouble(left);
            Double rd = toDouble(right);
            if (ld != null && rd != null) {
                return compareResult(op, Double.compare(ld, rd));
            }
        }
        if (left instanceof Boolean lb && right instanceof Boolean rb) {
            return switch (op) {
                case "eq" -> lb.equals(rb);
                case "ne" -> !lb.equals(rb);
                default -> false;
            };
        }
        int cmp = strVal(left).compareToIgnoreCase(strVal(right));
        return compareResult(op, cmp);
    }

    private static boolean compareResult(String op, int cmp) {
        return switch (op) {
            case "eq" -> cmp == 0;
            case "ne" -> cmp != 0;
            case "gt" -> cmp > 0;
            case "ge" -> cmp >= 0;
            case "lt" -> cmp < 0;
            case "le" -> cmp <= 0;
            default -> false;
        };
    }

    private static Instant toInstant(Object val) {
        if (val instanceof Instant i) {
            return i;
        }
        try {
            return Instant.parse(String.valueOf(val).trim());
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static Double toDouble(Object val) {
        if (val instanceof Number n) {
            return n.doubleValue();
        }
        return parseDoubleQuiet(String.valueOf(val));
    }

    private static Double parseDouble(String raw) {
        Double d = parseDoubleQuiet(raw);
        if (d == null) {
            throw DavException.badRequest("Invalid number in $filter: " + raw);
        }
        return d;
    }

    private static Double parseDoubleQuiet(String raw) {
        try {
            return Double.parseDouble(raw.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String strVal(Object val) {
        return val == null ? "" : String.valueOf(val);
    }
}
