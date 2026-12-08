package ltde;

import javax.swing.JOptionPane;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Incident report: one HTML page (opens in the browser; print it or save it as PDF) with the security status, the open
 * alerts ranked by risk with their ATT&amp;CK technique and what to do, the attack stages seen, the devices, and the
 * top recommendations - the mitigations that address the most open alerts.
 */
final class Report {
    private Report() {}

    static void create(SocWindow window) {
        try {
            Path dir = Path.of(System.getProperty("user.home"), "Documents", "LTDE Reports");
            Files.createDirectories(dir);
            Path file = dir.resolve("LTDE report " + LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH-mm")) + ".html");
            Files.writeString(file, html(window), StandardCharsets.UTF_8);
            window.setStatus("Report saved: " + file);
            try {
                java.awt.Desktop.getDesktop().browse(file.toUri());
            } catch (Exception e) {
                JOptionPane.showMessageDialog(window, "Report saved:\n" + file);
            }
        } catch (Exception e) {
            JOptionPane.showMessageDialog(window, "Could not create the report: " + e.getMessage());
        }
    }

    static String html(SocWindow window) {
        Store store = window.store;
        List<Alert> open = store.alerts(Threat.Severity.LOW, "", null, "open");
        Map<String, Integer> repeats = store.repeatCounts();
        Map<Alert, Risk> risk = new HashMap<>();
        for (Alert a : open) risk.put(a, Risk.of(a, repeats.getOrDefault(a.device + "|" + a.title, 1)));
        List<Alert> ranked = new ArrayList<>(open);
        ranked.sort(Comparator.comparingInt((Alert a) -> risk.get(a).score).reversed());
        int top = ranked.isEmpty() ? 0 : risk.get(ranked.get(0)).score;
        String verdict = top >= 85 ? "Possible intrusion" : top >= 65 ? "At risk" : top >= 40 ? "Needs attention" : "All clear";
        String vColor = top >= 85 ? "#DC2626" : top >= 65 ? "#EA580C" : top >= 40 ? "#CA8A04" : "#16A34A";
        int[] bySev = new int[4];
        for (Alert a : open) bySev[a.severity.ordinal()]++;
        List<Store.Device> devs = store.devices();

        StringBuilder h = new StringBuilder("<!DOCTYPE html><html><head><meta charset='utf-8'><title>LTDE incident report</title><style>"
                + "body{font-family:Segoe UI,Arial,sans-serif;margin:32px auto;max-width:1100px;color:#0f172a}"
                + "h1{margin-bottom:0}h2{border-bottom:2px solid #e2e8f0;padding-bottom:4px;margin-top:32px}"
                + "table{border-collapse:collapse;width:100%;font-size:14px}th,td{border:1px solid #e2e8f0;padding:6px 8px;text-align:left;vertical-align:top}"
                + "th{background:#f1f5f9}.b{color:#fff;padding:2px 8px;border-radius:4px;font-weight:bold;white-space:nowrap}"
                + ".muted{color:#64748b}.cards{display:flex;gap:16px}.card{flex:1;border:1px solid #e2e8f0;border-radius:8px;padding:12px 16px}"
                + ".big{font-size:26px;font-weight:bold}@media print{a{color:inherit;text-decoration:none}}</style></head><body>");
        h.append("<h1>Security incident report</h1><div class='muted'>LTDE - Log Analysis and Threat Detection &middot; created ")
                .append(LocalDateTime.now().format(SocWindow.TIME)).append(" on ").append(esc(window.cluster.me.host)).append("</div>");

        h.append("<h2>Summary</h2><div class='cards'>")
                .append("<div class='card'><div class='muted'>Security status</div><div class='big' style='color:").append(vColor).append("'>").append(verdict).append("</div></div>")
                .append("<div class='card'><div class='muted'>Open alerts</div><div class='big'>").append(open.size()).append("</div>")
                .append(bySev[3]).append(" critical, ").append(bySev[2]).append(" high, ").append(bySev[1]).append(" medium, ").append(bySev[0]).append(" low</div>")
                .append("<div class='card'><div class='muted'>Devices monitored</div><div class='big'>").append(devs.size()).append("</div></div>")
                .append("<div class='card'><div class='muted'>Logs analysed</div><div class='big'>").append(String.format("%,d", store.totalEvents())).append("</div></div></div>");
        if (!ranked.isEmpty()) {
            Alert first = ranked.get(0);
            h.append("<p><b>Most urgent:</b> ").append(esc(first.title)).append(" on ").append(esc(first.device)).append(" (risk ")
                    .append(risk.get(first).score).append("/100). ").append(esc(first.advice)).append("</p>");
        }

        // attack stages
        Map<String, Integer> stages = new LinkedHashMap<>();
        for (String t : Mitre.TACTICS) stages.put(t, 0);
        for (Alert a : open) if (stages.containsKey(a.tactic)) stages.merge(a.tactic, 1, Integer::sum);
        h.append("<h2>Attack stages seen (MITRE ATT&amp;CK)</h2><p class='muted'>The further right an attack gets, the more serious it is. ")
                .append("Alerts in several stages on the same device can mean one attacker progressing through an attack.</p><table><tr>");
        for (String t : Mitre.TACTICS) h.append("<th style='font-size:11px'>").append(t).append("</th>");
        h.append("</tr><tr>");
        for (String t : Mitre.TACTICS) {
            int n = stages.get(t);
            h.append("<td style='text-align:center;font-weight:bold;").append(n > 0 ? "background:#fee2e2" : "color:#cbd5e1").append("'>").append(n).append("</td>");
        }
        h.append("</tr></table>");

        // open alerts
        h.append("<h2>Open alerts, highest risk first</h2>");
        if (ranked.isEmpty()) h.append("<p>No open alerts.</p>");
        else {
            h.append("<table><tr><th>Risk</th><th>Severity</th><th>Alert</th><th>Device</th><th>Source</th><th>ATT&amp;CK</th><th>What to do</th><th>Time</th></tr>");
            for (Alert a : ranked.subList(0, Math.min(60, ranked.size()))) {
                Risk r = risk.get(a);
                h.append("<tr><td><span class='b' style='background:").append(AlertDialog.hex(r.color())).append("'>").append(r.score).append(" ").append(r.level).append("</span></td>")
                        .append("<td><span class='b' style='background:").append(AlertDialog.hex(AlertsPanel.color(a.severity))).append("'>").append(a.severity).append("</span></td>")
                        .append("<td><b>").append(esc(a.title)).append("</b><br><span class='muted'>").append(esc(a.details)).append("</span></td>")
                        .append("<td>").append(esc(a.device)).append("</td><td>").append(esc(a.who)).append("</td><td>");
                if (a.technique.isEmpty()) h.append("-");
                else h.append("<a href='").append(Mitre.url(a.technique)).append("'>").append(esc(a.techniqueLabel())).append("</a><br><span class='muted'>").append(esc(a.tactic)).append("</span>");
                h.append("</td><td>").append(esc(a.advice)).append("</td><td style='white-space:nowrap'>").append(SocWindow.time(a.time)).append("</td></tr>");
            }
            h.append("</table>");
            if (ranked.size() > 60) h.append("<p class='muted'>... and ").append(ranked.size() - 60).append(" more (lower risk).</p>");
        }

        // recommendations: mitigations ranked by how many open alerts (weighted by risk) they address
        Map<String, Integer> weight = new HashMap<>();
        Map<String, String[]> info = new HashMap<>();
        Map<String, java.util.Set<String>> covers = new HashMap<>();
        for (Alert a : open) {
            if (a.technique.isEmpty()) continue;
            for (String[] m : Mitre.mitigations(a.technique)) {
                weight.merge(m[0], risk.get(a).score, Integer::sum);
                info.put(m[0], m);
                covers.computeIfAbsent(m[0], k -> new java.util.TreeSet<>()).add(a.title);
            }
        }
        h.append("<h2>Top recommendations</h2><p class='muted'>The defences (MITRE ATT&amp;CK mitigations) that would have stopped or limited the most, and the most serious, of the open alerts.</p>");
        if (weight.isEmpty()) h.append("<p>No recommendations - there are no open alerts with an ATT&amp;CK technique.</p>");
        else {
            h.append("<table><tr><th>#</th><th>Mitigation</th><th>What to do</th><th>Helps against</th></tr>");
            int[] i = {1};
            weight.entrySet().stream().sorted(Map.Entry.<String, Integer>comparingByValue().reversed()).limit(8).forEach(e -> {
                String[] m = info.get(e.getKey());
                h.append("<tr><td>").append(i[0]++).append("</td><td><a href='https://attack.mitre.org/mitigations/").append(m[0]).append("/'>")
                        .append(m[0]).append("</a> <b>").append(esc(m[1])).append("</b></td><td>").append(esc(m[2])).append("</td><td>")
                        .append(esc(String.join(", ", covers.get(m[0])))).append("</td></tr>");
            });
            h.append("</table>");
        }

        // devices
        h.append("<h2>Devices</h2><table><tr><th>Device</th><th>Address</th><th>System</th><th>Status</th><th>Logs</th><th>Open alerts</th></tr>");
        Map<String, Integer> perDevice = new HashMap<>();
        for (Alert a : open) for (String d : a.device.split(", ")) perDevice.merge(d, 1, Integer::sum);
        for (Store.Device d : devs) {
            h.append("<tr><td>").append(esc(d.name)).append("</td><td>").append(esc(d.ip)).append("</td><td>").append(esc(d.os)).append("</td><td>")
                    .append(esc(d.health)).append("</td><td>").append(String.format("%,d", d.events)).append("</td><td>")
                    .append(perDevice.getOrDefault(d.name, 0)).append("</td></tr>");
        }
        h.append("</table><p class='muted' style='margin-top:32px'>Generated by LTDE (MPI-based multi-threaded log analysis and threat detection). ")
                .append("Severity = how dangerous this kind of threat is; risk = how urgent this particular case is (success, admin accounts, internet sources, repetition, age).</p></body></html>");
        return h.toString();
    }

    private static String esc(String s) {
        return AlertDialog.esc(s);
    }
}
