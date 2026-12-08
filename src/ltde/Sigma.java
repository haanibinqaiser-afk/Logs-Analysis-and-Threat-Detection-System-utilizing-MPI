package ltde;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * A Sigma rule engine. Sigma (sigmahq.io) is the common, open format for SIEM detection rules: a YAML file says
 * which log it applies to (logsource), what to look for (detection: selections + a condition) and how bad it is
 * (level), and tags it with MITRE ATT&amp;CK tactics and techniques.
 * <p>
 * LTDE ships a set of rules inside LTDE.jar (folder ltde/rules) and also loads every *.yml file in the
 * "rules" folder of the SOC computer; the SOC sends those custom rules to every agent with each order, so all
 * computers use the same rules. Rules are checked on the agents, by the analysis threads, for every log line.
 * <p>
 * Supported: selections as maps (AND), lists of maps (OR), keyword lists; value lists (OR); modifiers contains,
 * startswith, endswith, re, all, cidr, windash; wildcards * and ?; conditions with and / or / not / brackets,
 * "1 of x*", "all of x*", "1 of them", "all of them".
 */
public final class Sigma {
    private Sigma() {}

    /** One loaded rule. Immutable after loading, so all threads can use it at the same time. */
    public static final class Rule {
        public final String file, id, title, description, level, falsePositives;
        public final Threat.Severity severity;
        public final String tactic, technique;
        public final List<String> tactics = new ArrayList<>(), techniques = new ArrayList<>();
        /** {tactic, technique} pairs, each technique with the tactic tag written before it. */
        public final List<String[]> mapping = new ArrayList<>();
        final String product, service, category;
        final Map<String, Matcher> selections = new LinkedHashMap<>();
        final Cond condition;

        Rule(String file, Map<String, Object> y) {
            this.file = file;
            title = str(y.get("title"), file);
            id = str(y.get("id"), file);
            description = str(y.get("description"), "");
            level = str(y.get("level"), "medium").toLowerCase(Locale.ROOT);
            severity = switch (level) {
                case "critical" -> Threat.Severity.CRITICAL;
                case "high" -> Threat.Severity.HIGH;
                case "medium" -> Threat.Severity.MEDIUM;
                default -> Threat.Severity.LOW;
            };
            Object fp = y.get("falsepositives");
            falsePositives = fp instanceof List<?> l ? String.join("; ", l.stream().map(String::valueOf).toList()) : str(fp, "");
            if (y.get("tags") instanceof List<?> tags) {
                for (Object t : tags) {
                    String tag = String.valueOf(t).toLowerCase(Locale.ROOT);
                    String ta = Mitre.tacticOfTag(tag), te = Mitre.techniqueOfTag(tag);
                    if (ta != null) tactics.add(ta);
                    if (te != null) {
                        techniques.add(te);
                        mapping.add(new String[]{tactics.isEmpty() ? "" : tactics.get(tactics.size() - 1), te});
                    }
                }
            }
            tactic = tactics.isEmpty() ? "" : tactics.get(0);
            technique = techniques.isEmpty() ? "" : techniques.get(0);
            Map<?, ?> ls = y.get("logsource") instanceof Map<?, ?> m ? m : Map.of();
            product = lower(ls.get("product"));
            service = lower(ls.get("service"));
            category = lower(ls.get("category"));
            if (!(y.get("detection") instanceof Map<?, ?> det)) throw new IllegalArgumentException("no 'detection' section");
            for (Map.Entry<?, ?> e : det.entrySet()) {
                String name = String.valueOf(e.getKey());
                if (!name.equals("condition") && !name.equals("timeframe")) selections.put(name, Matcher.of(e.getValue()));
            }
            Object c = det.get("condition");
            String condText = c instanceof List<?> l && !l.isEmpty() ? String.valueOf(l.get(0)) : str(c, "");
            if (condText.isBlank()) throw new IllegalArgumentException("no 'condition'");
            condition = new CondParser(condText, selections.keySet()).parse();
        }

        /** Does this rule's logsource fit the event (product, service and category)? */
        boolean applies(LogEvent e) {
            String fmt = e.format == null ? "" : e.format;
            if (product != null) {
                if (product.equals("windows") && !fmt.equals("windows")) return false;
                if (product.equals("linux") && !fmt.equals("syslog")) return false;
            }
            if (service != null && !serviceMatches(service, e, fmt)) return false;
            if (category != null && !categoryMatches(category, e, fmt)) return false;
            return true;
        }

        boolean matches(Fields f) {
            return condition.eval(f, selections);
        }
    }

    private static boolean serviceMatches(String service, LogEvent e, String fmt) {
        String src = e.source == null ? "" : e.source;
        return switch (service) {
            case "security" -> src.equals("Security");
            case "system" -> src.equals("System");
            case "application" -> src.equals("Application");
            case "powershell" -> src.equals("PowerShell");
            case "sysmon" -> src.equals("Sysmon");
            case "windefend" -> src.equals("Defender");
            case "taskscheduler" -> src.equals("Task Scheduler");
            case "firewall-as" -> src.equals("Firewall");
            case "terminalservices-localsessionmanager", "terminalservices" -> src.equals("Remote Desktop");
            case "auth", "sshd", "sudo", "syslog", "cron" -> fmt.equals("syslog");
            case "apache", "nginx", "webserver" -> fmt.equals("web");
            default -> src.equalsIgnoreCase(service);
        };
    }

    private static boolean categoryMatches(String category, LogEvent e, String fmt) {
        String src = e.source == null ? "" : e.source, id = e.eventId == null ? "" : e.eventId;
        boolean sysmon = src.equals("Sysmon");
        return switch (category) {
            case "process_creation" -> (sysmon && id.equals("1")) || (src.equals("Security") && id.equals("4688"));
            case "network_connection" -> sysmon && id.equals("3");
            case "process_access" -> sysmon && id.equals("10");
            case "file_event" -> sysmon && id.equals("11");
            case "registry_set", "registry_event", "registry_add" -> sysmon && (id.equals("12") || id.equals("13") || id.equals("14"));
            case "dns_query" -> sysmon && id.equals("22");
            case "image_load" -> sysmon && id.equals("7");
            case "ps_script" -> src.equals("PowerShell") && id.equals("4104");
            case "webserver" -> fmt.equals("web");
            default -> false;
        };
    }

    // ------------------------------------------------------------------ the fields of one event

    /** The fields a rule can ask for. Windows EventData fields are read from the raw XML only when a rule needs them. */
    static final class Fields {
        final LogEvent e;
        final String raw;
        private Map<String, String> data;

        Fields(LogEvent e, String raw) {
            this.e = e;
            this.raw = raw;
        }

        /** The value of a field (null if the event does not have it). */
        String get(String name) {
            switch (name) {
                case "EventID": return e.eventId;
                case "Channel": return e.channel != null ? e.channel : e.source;
                case "Computer": return e.device;
                case "Provider_Name": return attribute("Provider Name='");
                default: break;
            }
            if ("windows".equals(e.format)) {
                String v = data().get(name);
                if (v == null) {                                   // Security 4688 uses other names than Sysmon
                    if (name.equals("Image")) v = data().get("NewProcessName");
                    else if (name.equals("ParentImage")) v = data().get("ParentProcessName");
                    else if (name.equals("User")) v = data().get("SubjectUserName");
                    else if (name.equals("Message")) v = e.message;
                }
                return v;
            }
            return switch (name.toLowerCase(Locale.ROOT)) {
                case "message", "msg", "cs-uri-query", "cs-uri", "cs-uri-stem", "url", "request" -> e.message;
                case "ip", "c-ip", "src_ip", "source_ip", "clientip" -> e.ip;
                case "user", "username", "cs-username" -> e.user;
                case "program", "process", "application", "eventid", "sc-status" -> e.eventId;
                case "source" -> e.source;
                default -> null;
            };
        }

        /** Text searched by keyword rules: the message, plus every EventData value for Windows events. */
        String keywordsText() {
            if (!"windows".equals(e.format)) return e.message;
            return e.message + " " + String.join(" ", data().values());
        }

        private Map<String, String> data() {
            if (data == null) {
                data = new HashMap<>();
                if (raw != null) {
                    int i = 0;
                    while ((i = raw.indexOf("<Data Name='", i)) >= 0) {
                        int nameEnd = raw.indexOf('\'', i + 12);
                        int gt = raw.indexOf('>', nameEnd);
                        if (nameEnd < 0 || gt < 0) break;
                        String key = raw.substring(i + 12, nameEnd);
                        if (raw.charAt(gt - 1) == '/') {            // <Data Name='x'/>
                            data.put(key, "");
                            i = gt;
                            continue;
                        }
                        int end = raw.indexOf("</Data>", gt);
                        if (end < 0) break;
                        data.put(key, unescape(raw.substring(gt + 1, end)));
                        i = end;
                    }
                }
            }
            return data;
        }

        private String attribute(String marker) {
            if (raw == null) return null;
            int i = raw.indexOf(marker);
            if (i < 0) return null;
            int st = i + marker.length(), end = raw.indexOf('\'', st);
            return end < 0 ? null : raw.substring(st, end);
        }
    }

    static String unescape(String s) {
        if (s.indexOf('&') < 0) return s;
        return s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'")
                .replace("&#13;", "").replace("&#10;", " ").replace("&amp;", "&");
    }

    // ------------------------------------------------------------------ selections

    /** One selection of the detection section. */
    interface Matcher {
        boolean test(Fields f);

        @SuppressWarnings("unchecked")
        static Matcher of(Object v) {
            if (v instanceof Map<?, ?> m) {                            // all fields must match
                List<Matcher> all = new ArrayList<>();
                for (Map.Entry<?, ?> e : m.entrySet()) all.add(new FieldMatcher(String.valueOf(e.getKey()), e.getValue()));
                return f -> {
                    for (Matcher x : all) if (!x.test(f)) return false;
                    return true;
                };
            }
            if (v instanceof List<?> l && !l.isEmpty() && l.get(0) instanceof Map) {   // any of the maps
                List<Matcher> any = new ArrayList<>();
                for (Object o : l) any.add(of(o));
                return f -> {
                    for (Matcher x : any) if (x.test(f)) return true;
                    return false;
                };
            }
            List<Object> words = v instanceof List<?> l ? (List<Object>) l : Collections.singletonList(v);   // keywords
            List<String> lower = words.stream().map(w -> String.valueOf(w).toLowerCase(Locale.ROOT)).toList();
            return f -> {
                String text = f.keywordsText().toLowerCase(Locale.ROOT);
                for (String w : lower) if (glob(text, "*" + w + "*")) return true;
                return false;
            };
        }
    }

    /** "Field|modifier|modifier: value or list of values". */
    static final class FieldMatcher implements Matcher {
        final String field;
        final boolean all, contains, starts, ends, re, cidr;
        final List<String> values = new ArrayList<>();
        final List<Pattern> patterns = new ArrayList<>();

        FieldMatcher(String key, Object v) {
            String[] parts = key.split("\\|");
            field = parts[0];
            boolean a = false, c = false, s = false, e = false, r = false, ci = false, windash = false;
            for (int i = 1; i < parts.length; i++) {
                switch (parts[i].toLowerCase(Locale.ROOT)) {
                    case "all" -> a = true;
                    case "contains" -> c = true;
                    case "startswith" -> s = true;
                    case "endswith" -> e = true;
                    case "re" -> r = true;
                    case "cidr" -> ci = true;
                    case "windash" -> windash = true;
                    case "i", "m", "s" -> { }                          // regex flags: case is ignored anyway
                    default -> throw new IllegalArgumentException("unsupported modifier '" + parts[i] + "'");
                }
            }
            all = a; contains = c; starts = s; ends = e; re = r; cidr = ci;
            List<?> raw = v instanceof List<?> l ? l : Collections.singletonList(v);
            for (Object o : raw) {
                String val = o == null ? null : String.valueOf(o);
                if (re && val != null) patterns.add(Pattern.compile(val, Pattern.CASE_INSENSITIVE));
                values.add(val == null ? null : val.toLowerCase(Locale.ROOT));
                if (windash && val != null && val.startsWith("-")) values.add("/" + val.substring(1).toLowerCase(Locale.ROOT));
            }
        }

        @Override
        public boolean test(Fields f) {
            String actual = f.get(field);
            if (re) {
                if (actual == null) return false;
                for (Pattern p : patterns) {
                    boolean m = p.matcher(actual).find();
                    if (all && !m) return false;
                    if (!all && m) return true;
                }
                return all;
            }
            String a = actual == null ? null : actual.toLowerCase(Locale.ROOT);
            for (String v : values) {
                boolean m = one(a, v);
                if (all && !m) return false;
                if (!all && m) return true;
            }
            return all;
        }

        private boolean one(String a, String v) {
            if (v == null) return a == null || a.isEmpty();          // "Field: null" = the field is missing / empty
            if (a == null) return false;
            if (cidr) return inCidr(a, v);
            if (contains) return v.indexOf('*') >= 0 ? glob(a, "*" + v + "*") : a.contains(v);
            if (starts) return v.indexOf('*') >= 0 ? glob(a, v + "*") : a.startsWith(v);
            if (ends) return v.indexOf('*') >= 0 ? glob(a, "*" + v) : a.endsWith(v);
            return v.indexOf('*') >= 0 || v.indexOf('?') >= 0 ? glob(a, v) : a.equals(v);
        }
    }

    /** Wildcard match: * = any text, ? = one character (whole string). */
    static boolean glob(String text, String pattern) {
        int t = 0, p = 0, star = -1, mark = 0;
        while (t < text.length()) {
            if (p < pattern.length() && (pattern.charAt(p) == '?' || pattern.charAt(p) == text.charAt(t))) {
                t++;
                p++;
            } else if (p < pattern.length() && pattern.charAt(p) == '*') {
                star = p++;
                mark = t;
            } else if (star >= 0) {
                p = star + 1;
                t = ++mark;
            } else {
                return false;
            }
        }
        while (p < pattern.length() && pattern.charAt(p) == '*') p++;
        return p == pattern.length();
    }

    /** Is the IPv4 address inside the network written as a.b.c.d/n? */
    static boolean inCidr(String ip, String cidr) {
        try {
            String[] c = cidr.split("/");
            int bits = c.length > 1 ? Integer.parseInt(c[1]) : 32;
            long mask = bits == 0 ? 0 : (0xFFFFFFFFL << (32 - bits)) & 0xFFFFFFFFL;
            return (ipv4(ip) & mask) == (ipv4(c[0]) & mask);
        } catch (Exception e) {
            return false;
        }
    }

    private static long ipv4(String s) {
        String[] p = s.trim().split("\\.");
        if (p.length != 4) throw new IllegalArgumentException();
        long v = 0;
        for (String x : p) v = (v << 8) | Integer.parseInt(x);
        return v;
    }

    // ------------------------------------------------------------------ condition

    interface Cond {
        boolean eval(Fields f, Map<String, Matcher> sel);
    }

    /** Parses "selection and not (filter1 or filter2)" / "1 of selection_*" into a tree. */
    static final class CondParser {
        private final List<String> tokens = new ArrayList<>();
        private final java.util.Set<String> names;
        private int pos;

        CondParser(String text, java.util.Set<String> names) {
            this.names = names;
            java.util.regex.Matcher m = Pattern.compile("\\(|\\)|[^\\s()]+").matcher(text);
            while (m.find()) tokens.add(m.group());
        }

        Cond parse() {
            Cond c = or();
            if (pos != tokens.size()) throw new IllegalArgumentException("condition: unexpected '" + tokens.get(pos) + "'");
            return c;
        }

        private Cond or() {
            Cond left = and();
            while (peek("or")) {
                pos++;
                Cond l = left, r = and();
                left = (f, s) -> l.eval(f, s) || r.eval(f, s);
            }
            return left;
        }

        private Cond and() {
            Cond left = not();
            while (peek("and")) {
                pos++;
                Cond l = left, r = not();
                left = (f, s) -> l.eval(f, s) && r.eval(f, s);
            }
            return left;
        }

        private Cond not() {
            if (peek("not")) {
                pos++;
                Cond inner = not();
                return (f, s) -> !inner.eval(f, s);
            }
            return primary();
        }

        private Cond primary() {
            if (pos >= tokens.size()) throw new IllegalArgumentException("condition ends too early");
            String t = tokens.get(pos++);
            if (t.equals("(")) {
                Cond c = or();
                if (!peek(")")) throw new IllegalArgumentException("condition: missing ')'");
                pos++;
                return c;
            }
            if ((t.equals("1") || t.equalsIgnoreCase("all") || t.equalsIgnoreCase("any")) && peek("of")) {
                pos++;
                if (pos >= tokens.size()) throw new IllegalArgumentException("condition: 'of' needs a name");
                String target = tokens.get(pos++);
                List<String> group = new ArrayList<>();
                for (String n : names) if (target.equals("them") || glob(n, target)) group.add(n);
                if (group.isEmpty()) throw new IllegalArgumentException("condition: nothing matches '" + target + "'");
                boolean every = t.equalsIgnoreCase("all");
                return (f, s) -> {
                    for (String n : group) {
                        boolean m = s.get(n).test(f);
                        if (every && !m) return false;
                        if (!every && m) return true;
                    }
                    return every;
                };
            }
            if (!names.contains(t)) throw new IllegalArgumentException("condition: unknown selection '" + t + "'");
            return (f, s) -> s.get(t).test(f);
        }

        private boolean peek(String word) {
            return pos < tokens.size() && tokens.get(pos).equalsIgnoreCase(word);
        }
    }

    // ------------------------------------------------------------------ loading and checking

    /** Rules shipped inside LTDE.jar. */
    private static volatile List<Rule> builtIn;
    /** Rules sent by the SOC server (custom rules), and the text they came from. */
    private static volatile List<Rule> custom = List.of();
    private static volatile Map<String, String> customSource = Map.of();
    /** Files that could not be loaded, with the reason (shown on the SOC's ATT&amp;CK tab). */
    public static final List<String> problems = Collections.synchronizedList(new ArrayList<>());

    /** Every active rule: the built-in ones plus the custom ones. */
    public static List<Rule> rules() {
        if (builtIn == null) loadBuiltIn();
        List<Rule> all = new ArrayList<>(builtIn);
        all.addAll(custom);
        return all;
    }

    private static synchronized void loadBuiltIn() {
        if (builtIn != null) return;
        List<Rule> out = new ArrayList<>();
        try (InputStream idx = Sigma.class.getResourceAsStream("rules/index.txt")) {
            if (idx != null) {
                for (String name : new String(idx.readAllBytes(), StandardCharsets.UTF_8).split("\\s+")) {
                    if (name.isBlank()) continue;
                    try (InputStream in = Sigma.class.getResourceAsStream("rules/" + name)) {
                        if (in == null) continue;
                        out.add(new Rule(name, Yaml.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8))));
                    } catch (Exception e) {
                        problems.add(name + ": " + e.getMessage());
                    }
                }
            }
        } catch (Exception e) {
            problems.add("built-in rules: " + e.getMessage());
        }
        builtIn = List.copyOf(out);
    }

    /** SOC server: reads every *.yml / *.yaml in the folder (file name -> text), to be sent to the agents. */
    public static Map<String, String> readFolder(Path folder) {
        Map<String, String> out = new LinkedHashMap<>();
        if (!Files.isDirectory(folder)) return out;
        try (Stream<Path> s = Files.list(folder)) {
            for (Path p : s.sorted().toList()) {
                if (p.toString().matches("(?i).*\\.ya?ml$") && Files.size(p) < 200_000) {
                    out.put(p.getFileName().toString(), Files.readString(p));
                }
            }
        } catch (Exception e) {
            problems.add(folder + ": " + e.getMessage());
        }
        return out;
    }

    /** Uses these custom rules from now on (only re-parsed when they changed). Returns the problems found. */
    public static synchronized List<String> setCustom(Map<String, String> files) {
        if (files == null) files = Map.of();
        if (files.equals(customSource)) return List.of();
        List<Rule> out = new ArrayList<>();
        List<String> bad = new ArrayList<>();
        for (Map.Entry<String, String> f : files.entrySet()) {
            try {
                out.add(new Rule(f.getKey(), Yaml.parse(f.getValue())));
            } catch (Exception e) {
                bad.add(f.getKey() + ": " + e.getMessage());
            }
        }
        problems.removeIf(p -> !p.startsWith("built-in"));
        problems.addAll(bad);
        custom = List.copyOf(out);
        customSource = Map.copyOf(files);
        return bad;
    }

    /** Checks one event against every rule and adds an alert for each rule that matches. {@code raw} = the original line. */
    public static void check(LogEvent e, String raw, List<Alert> out) {
        Fields f = null;
        for (Rule r : rules()) {
            if (!r.applies(e)) continue;
            if (f == null) f = new Fields(e, raw);
            if (r.matches(f)) out.add(alert(e, r));
        }
    }

    static Alert alert(LogEvent e, Rule r) {
        String advice = "Check the evidence below. If it was not expected, respond from the Alerts tab (block the address, disable the account or isolate the computer)."
                + (r.falsePositives.isEmpty() ? "" : " Possible harmless causes: " + r.falsePositives + ".");
        return new Alert(e.time, e.device, null, e.ip != null ? e.ip : e.user, e.message, r.title, r.severity, r.tactic,
                r.technique, r.description, advice, "Sigma: " + r.file);
    }

    private static String str(Object o, String def) {
        return o == null ? def : String.valueOf(o).trim();
    }

    private static String lower(Object o) {
        return o == null ? null : String.valueOf(o).trim().toLowerCase(Locale.ROOT);
    }
}
