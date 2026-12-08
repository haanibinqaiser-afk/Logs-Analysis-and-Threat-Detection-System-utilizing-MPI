package ltde;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A small YAML reader - just enough for Sigma rule files, so LTDE needs no extra library.
 * Supports: nested maps and lists by indentation, "- item" lists (also lists of maps), inline lists [a, b],
 * single- and double-quoted strings, comments, and block text (| or &gt;). Values are Strings, Lists or Maps.
 */
final class Yaml {
    private Yaml() {}

    private record Line(int indent, String text, int number) {}

    /** Parses one YAML document into a Map. Throws IllegalArgumentException with the line number on bad input. */
    static Map<String, Object> parse(String text) {
        List<Line> lines = new ArrayList<>();
        String[] raw = text.replace("\t", "    ").split("\r?\n");
        for (int i = 0; i < raw.length; i++) {
            String l = stripComment(raw[i]);
            if (l.isBlank() || l.trim().equals("---")) continue;
            int indent = 0;
            while (indent < l.length() && l.charAt(indent) == ' ') indent++;
            lines.add(new Line(indent, l.substring(indent).stripTrailing(), i + 1));
        }
        int[] pos = {0};
        Object root = block(lines, pos, lines.isEmpty() ? 0 : lines.get(0).indent);
        if (!(root instanceof Map)) throw new IllegalArgumentException("a rule file must be a map of keys");
        @SuppressWarnings("unchecked") Map<String, Object> m = (Map<String, Object>) root;
        return m;
    }

    /** Reads the block that starts at pos and has this indentation: a list (lines start with "- ") or a map. */
    private static Object block(List<Line> lines, int[] pos, int indent) {
        if (pos[0] >= lines.size()) return null;
        return lines.get(pos[0]).text.startsWith("- ") || lines.get(pos[0]).text.equals("-")
                ? list(lines, pos, indent) : map(lines, pos, indent);
    }

    private static Map<String, Object> map(List<Line> lines, int[] pos, int indent) {
        Map<String, Object> m = new LinkedHashMap<>();
        while (pos[0] < lines.size()) {
            Line l = lines.get(pos[0]);
            if (l.indent < indent) break;
            if (l.indent > indent) throw new IllegalArgumentException("line " + l.number + ": unexpected indentation");
            if (l.text.startsWith("- ")) break;
            entry(lines, pos, l.text, indent, l.number, m);
        }
        return m;
    }

    /** Reads "key: value" (value may continue in the indented lines below) into the map. */
    private static void entry(List<Line> lines, int[] pos, String text, int indent, int number, Map<String, Object> m) {
        int colon = keyColon(text);
        if (colon < 0) throw new IllegalArgumentException("line " + number + ": expected 'key: value'");
        String key = unquote(text.substring(0, colon).trim());
        String rest = text.substring(colon + 1).trim();
        pos[0]++;
        if (rest.equals("|") || rest.equals(">") || rest.equals("|-") || rest.equals(">-")) {
            StringBuilder sb = new StringBuilder();
            while (pos[0] < lines.size() && lines.get(pos[0]).indent > indent) {
                if (sb.length() > 0) sb.append(rest.startsWith("|") ? "\n" : " ");
                sb.append(lines.get(pos[0]++).text);
            }
            m.put(key, sb.toString());
        } else if (!rest.isEmpty()) {
            m.put(key, scalarOrInline(rest));
        } else if (pos[0] < lines.size() && lines.get(pos[0]).indent > indent) {
            m.put(key, block(lines, pos, lines.get(pos[0]).indent));
        } else if (pos[0] < lines.size() && lines.get(pos[0]).indent == indent && lines.get(pos[0]).text.startsWith("- ")) {
            m.put(key, list(lines, pos, indent));             // "key:" followed by a list at the same indentation
        } else {
            m.put(key, null);
        }
    }

    private static List<Object> list(List<Line> lines, int[] pos, int indent) {
        List<Object> out = new ArrayList<>();
        while (pos[0] < lines.size()) {
            Line l = lines.get(pos[0]);
            if (l.indent != indent || !(l.text.startsWith("- ") || l.text.equals("-"))) break;
            String item = l.text.length() > 1 ? l.text.substring(2).trim() : "";
            int itemIndent = indent + 2;
            if (item.isEmpty()) {                               // "-" alone: the item is the indented block below
                pos[0]++;
                out.add(pos[0] < lines.size() && lines.get(pos[0]).indent > indent ? block(lines, pos, lines.get(pos[0]).indent) : null);
            } else if (keyColon(item) > 0 && !item.startsWith("'") && !item.startsWith("\"")) {
                // "- key: value" starts a map; its other keys follow, indented like "key"
                Map<String, Object> m = new LinkedHashMap<>();
                itemIndent = l.indent + 2 + (l.text.substring(2).length() - l.text.substring(2).stripLeading().length());
                entry(lines, pos, item, itemIndent, l.number, m);
                while (pos[0] < lines.size() && lines.get(pos[0]).indent == itemIndent && !lines.get(pos[0]).text.startsWith("- ")) {
                    Line n = lines.get(pos[0]);
                    entry(lines, pos, n.text, itemIndent, n.number, m);
                }
                out.add(m);
            } else {
                out.add(scalarOrInline(item));
                pos[0]++;
            }
        }
        return out;
    }

    /** Position of the colon that ends the key (not one inside quotes or a value such as a URL); -1 if none. */
    private static int keyColon(String s) {
        char q = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (q != 0) {
                if (c == q) q = 0;
            } else if (c == '\'' || c == '"') {
                if (i == 0) q = c;
            } else if (c == ':' && (i + 1 == s.length() || s.charAt(i + 1) == ' ')) {
                return i;
            }
        }
        return -1;
    }

    private static Object scalarOrInline(String s) {
        if (s.startsWith("[") && s.endsWith("]")) {
            List<Object> out = new ArrayList<>();
            String inner = s.substring(1, s.length() - 1).trim();
            if (inner.isEmpty()) return out;
            StringBuilder cur = new StringBuilder();
            char q = 0;
            for (int i = 0; i < inner.length(); i++) {
                char c = inner.charAt(i);
                if (q != 0) {
                    if (c == q) q = 0;
                    cur.append(c);
                } else if (c == '\'' || c == '"') {
                    q = c;
                    cur.append(c);
                } else if (c == ',') {
                    out.add(unquote(cur.toString().trim()));
                    cur.setLength(0);
                } else {
                    cur.append(c);
                }
            }
            out.add(unquote(cur.toString().trim()));
            return out;
        }
        String v = unquote(s);
        return s.equals("null") || s.equals("~") ? null : v;
    }

    /** Removes quotes: 'it''s' -> it's (single quotes keep backslashes), "a\"b" -> a"b. */
    static String unquote(String s) {
        if (s.length() >= 2 && s.startsWith("'") && s.endsWith("'")) return s.substring(1, s.length() - 1).replace("''", "'");
        if (s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"")) {
            StringBuilder sb = new StringBuilder();
            String in = s.substring(1, s.length() - 1);
            for (int i = 0; i < in.length(); i++) {
                char c = in.charAt(i);
                if (c == '\\' && i + 1 < in.length()) {
                    char n = in.charAt(++i);
                    sb.append(n == 'n' ? '\n' : n == 't' ? '\t' : n);
                } else {
                    sb.append(c);
                }
            }
            return sb.toString();
        }
        return s;
    }

    /** Removes a "# comment" that is not inside quotes. */
    private static String stripComment(String l) {
        char q = 0;
        for (int i = 0; i < l.length(); i++) {
            char c = l.charAt(i);
            if (q != 0) {
                if (c == q) q = 0;
            } else if (c == '\'' || c == '"') {
                q = c;
            } else if (c == '#' && (i == 0 || l.charAt(i - 1) == ' ')) {
                return l.substring(0, i);
            }
        }
        return l;
    }
}
