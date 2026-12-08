package ltde;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JEditorPane;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.UIManager;
import javax.swing.event.HyperlinkEvent;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * The details of one alert (double-click in the Alerts tab or on the Overview): severity and risk (with the reasons),
 * what happened, the MITRE ATT&amp;CK technique, how to mitigate it, the evidence logs, and response buttons.
 */
class AlertDialog extends JDialog {
    private final SocWindow window;
    private final Alert alert;
    private final List<LogEvent> evidence;

    static void show(SocWindow window, Alert a) {
        new AlertDialog(window, a).setVisible(true);
    }

    private AlertDialog(SocWindow window, Alert a) {
        super(window, a.title, false);
        this.window = window;
        this.alert = a;
        this.evidence = window.store.evidence(a, 25);
        Risk risk = window.store.risk(a);

        JEditorPane page = new JEditorPane("text/html", html(a, risk));
        page.setEditable(false);
        page.putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, true);
        page.setFont(UIManager.getFont("Label.font"));
        page.addHyperlinkListener(e -> {
            if (e.getEventType() != HyperlinkEvent.EventType.ACTIVATED) return;
            String d = e.getDescription();
            if (d.startsWith("log:")) {
                int i = Integer.parseInt(d.substring(4));
                if (i < evidence.size()) LogDialog.show(window, evidence.get(i));
            } else {
                browse(d);
            }
        });
        page.setCaretPosition(0);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 8));
        boolean ip = isIp(a.who);
        boolean account = !ip && !a.who.equals("-") && !a.who.isBlank();
        JLabel respond = new JLabel("Respond:");
        respond.setFont(respond.getFont().deriveFont(java.awt.Font.BOLD));
        buttons.add(respond);
        JButton block = red("Block " + (ip ? a.who : "an address") + "...", () -> respond("block_ip", ip ? a.who : ""));
        JButton disable = red("Disable " + (account ? "account " + a.who.replaceAll(" on .*", "") : "an account") + "...",
                () -> respond("disable_account", account ? a.who.replaceAll(" on .*", "") : ""));
        JButton isolate = red("Isolate the computer...", () -> respond("isolate", ""));
        buttons.add(block);
        buttons.add(disable);
        buttons.add(isolate);
        JButton undo = new JButton("Undo a response...");
        undo.addActionListener(e -> undo());
        buttons.add(undo);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 8));
        JButton handled = new JButton(a.status.open() ? "Mark as handled" : "Mark as not handled");
        handled.setToolTipText("Handled alerts are hidden from the list unless you untick 'Hide handled'");
        handled.addActionListener(e -> {
            a.status = a.status.open() ? Alert.Status.RESOLVED : Alert.Status.NEW;
            if (window.store.db != null) window.store.db.updateAlert(a);
            window.refreshViews();
            dispose();
        });
        JButton copy = new JButton("Copy as text");
        copy.addActionListener(e -> {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text(a, risk)), null);
            window.setStatus("Alert copied to the clipboard");
        });
        JButton close = new JButton("Close");
        close.addActionListener(e -> dispose());
        right.add(copy);
        right.add(handled);
        right.add(close);

        JPanel south = new JPanel(new BorderLayout());
        south.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, new Color(128, 128, 128, 80)));
        south.add(buttons, BorderLayout.WEST);
        south.add(right, BorderLayout.EAST);

        JScrollPane scroll = new JScrollPane(page);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        add(scroll, BorderLayout.CENTER);
        add(south, BorderLayout.SOUTH);
        getRootPane().registerKeyboardAction(e -> dispose(), javax.swing.KeyStroke.getKeyStroke("ESCAPE"),
                javax.swing.JComponent.WHEN_IN_FOCUSED_WINDOW);
        setSize(new Dimension(980, 760));
        setLocationRelativeTo(window);
    }

    // ------------------------------------------------------------------ the page

    private String html(Alert a, Risk risk) {
        String fg = hex(UIManager.getColor("Label.foreground")), muted = "#808a99";
        StringBuilder h = new StringBuilder("<html><body style='font-family:sans-serif; margin:14px; color:" + fg + "'>");
        h.append("<table cellpadding=0 cellspacing=0 width='100%'><tr><td>")
                .append("<div style='font-size:17pt'><b>").append(esc(a.title)).append("</b></div>")
                .append("<div style='color:").append(muted).append("'>").append(esc(a.device)).append(" &middot; ")
                .append(SocWindow.time(a.time)).append(" &middot; rule: ").append(esc(a.rule))
                .append(a.status.open() ? "" : " &middot; <b>handled</b>").append("</div></td>")
                .append("<td align=right valign=top>").append(badge("SEVERITY: " + a.severity, AlertsPanel.color(a.severity)))
                .append("&nbsp;").append(badge("RISK " + risk.score + "/100 - " + risk.level.toUpperCase(Locale.ROOT), risk.color()))
                .append("</td></tr></table>");

        section(h, "What happened");
        h.append("<p>").append(esc(a.explanation.isEmpty() ? a.title : a.explanation)).append("</p>");
        h.append("<table cellpadding=3>");
        row(h, "Device", a.device);
        row(h, isIp(a.who) ? "Source address" : "Account / source", a.who + (Risk.isPublicIp(a.who) ? "  (internet address)" : isIp(a.who) ? "  (internal address)" : ""));
        row(h, "When", SocWindow.time(a.time));
        row(h, "Evidence", a.details);
        h.append("</table>");

        section(h, "Risk " + risk.score + " / 100 (" + risk.level + ") - why");
        h.append("<ul>");
        for (String r : risk.reasons) h.append("<li>").append(esc(r)).append("</li>");
        h.append("</ul>");

        section(h, "MITRE ATT&amp;CK");
        if (a.technique.isEmpty()) {
            h.append("<p>No ATT&amp;CK technique is linked to this rule.</p>");
        } else {
            h.append("<table cellpadding=3>");
            row(h, "Tactic (the attacker's goal)", a.tactic.isEmpty() ? "-" : a.tactic + "  (stage " + (Mitre.TACTICS.indexOf(a.tactic) + 1) + " of 14)");
            h.append("<tr><td style='color:").append(muted).append("' valign=top nowrap>Technique</td><td><b>").append(esc(a.techniqueLabel()))
                    .append("</b> &nbsp; <a href='").append(Mitre.url(a.technique)).append("'>open on attack.mitre.org</a></td></tr>");
            String about = Mitre.about(a.technique);
            if (!about.isEmpty()) row(h, "What attackers do", about);
            h.append("</table>");
        }

        section(h, "What to do now");
        h.append("<ol>");
        for (String step : immediateSteps(a)) h.append("<li>").append(esc(step)).append("</li>");
        h.append("</ol>");

        List<String[]> mit = a.technique.isEmpty() ? List.of() : Mitre.mitigations(a.technique);
        if (!mit.isEmpty()) {
            section(h, "How to prevent it (ATT&amp;CK mitigations)");
            h.append("<table cellpadding=4>");
            for (String[] m : mit) {
                h.append("<tr><td valign=top nowrap><a href='https://attack.mitre.org/mitigations/").append(m[0]).append("/'>")
                        .append(m[0]).append("</a></td><td valign=top><b>").append(esc(m[1])).append("</b><br>").append(esc(m[2])).append("</td></tr>");
            }
            h.append("</table>");
        }

        section(h, "Evidence logs (" + evidence.size() + (evidence.size() == 25 ? "+" : "") + ") - click one to open it");
        if (evidence.isEmpty()) {
            h.append("<p style='color:").append(muted).append("'>The logs behind this alert are no longer in memory (older than what LTDE keeps loaded).</p>");
        } else {
            h.append("<table cellpadding=2>");
            for (int i = 0; i < evidence.size(); i++) {
                LogEvent e = evidence.get(i);
                String msg = e.message.length() > 140 ? e.message.substring(0, 137) + "..." : e.message;
                h.append("<tr><td nowrap valign=top><a href='log:").append(i).append("'>").append(SocWindow.time(e.time))
                        .append("</a></td><td nowrap valign=top>").append(esc(e.source)).append(" ").append(esc(e.eventId))
                        .append("</td><td>").append(esc(msg)).append("</td></tr>");
            }
            h.append("</table>");
        }
        return h.append("</body></html>").toString();
    }

    /** Concrete first steps: the rule's own advice, then what fits the evidence. */
    private List<String> immediateSteps(Alert a) {
        Set<String> s = new LinkedHashSet<>();
        if (!a.advice.isBlank()) s.add(a.advice);
        if (isIp(a.who) && Risk.isPublicIp(a.who)) s.add("Block " + a.who + " (button below) - it is an address on the internet.");
        else if (isIp(a.who)) s.add("Find which computer uses the internal address " + a.who + " and check it - it may be infected.");
        String t = a.technique.toUpperCase(Locale.ROOT);
        if (t.startsWith("T1110") || t.startsWith("T1078")) s.add("Check whether any sign-in from the same source SUCCEEDED (search the Logs tab for it).");
        if (a.severity.ordinal() >= Threat.Severity.HIGH.ordinal()) s.add("Look at what else happened on " + a.device + " around " + SocWindow.time(a.time) + " (evidence below).");
        if (a.severity == Threat.Severity.CRITICAL) s.add("If you cannot explain it, isolate the computer (button below) until it is checked.");
        return new ArrayList<>(s);
    }

    private static void section(StringBuilder h, String title) {
        h.append("<div style='margin-top:14px; margin-bottom:4px; font-size:12pt; border-bottom:1px solid #808a99'><b>")
                .append(title).append("</b></div>");
    }

    private static void row(StringBuilder h, String k, String v) {
        h.append("<tr><td style='color:#808a99' valign=top nowrap>").append(esc(k)).append("</td><td>").append(esc(v)).append("</td></tr>");
    }

    private static String badge(String text, Color c) {
        return "<span style='background:" + hex(c) + "; color:white; padding:3px'>&nbsp;<b>" + text + "</b>&nbsp;</span>";
    }

    /** The alert as plain text (for pasting into a ticket or chat). */
    private String text(Alert a, Risk risk) {
        StringBuilder t = new StringBuilder();
        t.append(a.title).append("\nSeverity: ").append(a.severity).append("   Risk: ").append(risk.score).append("/100 (").append(risk.level).append(")")
                .append("\nDevice: ").append(a.device).append("\nWhen: ").append(SocWindow.time(a.time)).append("\nSource: ").append(a.who)
                .append("\nATT&CK: ").append(a.tactic).append(" / ").append(a.techniqueLabel())
                .append("\n\nWhat happened: ").append(a.explanation).append("\nEvidence: ").append(a.details).append("\n\nWhat to do now:\n");
        int i = 1;
        for (String s : immediateSteps(a)) t.append(i++).append(". ").append(s).append('\n');
        List<String[]> mit = a.technique.isEmpty() ? List.of() : Mitre.mitigations(a.technique);
        if (!mit.isEmpty()) {
            t.append("\nPrevention (ATT&CK mitigations):\n");
            for (String[] m : mit) t.append("- ").append(m[0]).append(' ').append(m[1]).append(": ").append(m[2]).append('\n');
        }
        return t.toString();
    }

    // ------------------------------------------------------------------ response actions

    private JButton red(String text, Runnable r) {
        JButton b = new JButton(text);
        b.putClientProperty("FlatLaf.style", "foreground: #DC2626");
        b.addActionListener(e -> r.run());
        return b;
    }

    private void undo() {
        String[] opts = {"Unblock an address", "Enable an account again", "Release an isolated computer"};
        Object pick = JOptionPane.showInputDialog(this, "What do you want to undo?", "Undo a response", JOptionPane.QUESTION_MESSAGE, null, opts, opts[0]);
        if (pick == null) return;
        String action = pick == opts[0] ? "unblock_ip" : pick == opts[1] ? "enable_account" : "release";
        respond(action, action.equals("unblock_ip") && isIp(alert.who) ? alert.who : action.equals("enable_account") ? alert.who.replaceAll(" on .*", "") : "");
    }

    /** Asks where and what, shows the exact commands, and runs the action on the device(s) after confirmation. */
    private void respond(String action, String suggested) {
        String what = switch (action) {
            case "block_ip", "unblock_ip" -> "Address to " + (action.startsWith("un") ? "unblock" : "block");
            case "disable_account", "enable_account" -> "Account name";
            default -> null;
        };
        Set<String> choices = new LinkedHashSet<>();
        for (String d : alert.device.split(", ")) if (window.rankOf(d) >= 0) choices.add(d);
        for (Store.Device d : window.store.devices()) if (window.rankOf(d.name) >= 0) choices.add(d.name);
        if (action.contains("ip")) choices.add(ALL);
        if (choices.isEmpty()) {
            JOptionPane.showMessageDialog(this, "No connected computer to act on (the alert's computer is not connected now).");
            return;
        }
        JComboBox<String> where = new JComboBox<>(choices.toArray(new String[0]));
        JTextField target = new JTextField(suggested, 22);
        JPanel form = new JPanel(new GridLayout(0, 1, 0, 4));
        form.add(new JLabel("On which computer?"));
        form.add(where);
        if (what != null) {
            form.add(new JLabel(what + ":"));
            form.add(target);
        }
        if (JOptionPane.showConfirmDialog(this, form, title(action), JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) return;
        String t = what == null ? "" : target.getText().trim();
        List<String> hosts = new ArrayList<>();
        if (ALL.equals(where.getSelectedItem())) {
            for (String c : choices) if (!c.equals(ALL)) hosts.add(c);
        } else {
            hosts.add((String) where.getSelectedItem());
        }
        if (what != null) {
            String bad;
            try {
                bad = Responder.validate(action.replace("block_ip", "unblock_ip"), t);
            } catch (Exception ex) {
                bad = ex.getMessage();
            }
            if (bad != null) {
                JOptionPane.showMessageDialog(this, bad, title(action), JOptionPane.WARNING_MESSAGE);
                return;
            }
        }
        if (action.equals("isolate") && hosts.contains(window.cluster.me.host)) {
            JOptionPane.showMessageDialog(this, "The SOC server cannot isolate itself.");
            return;
        }
        Store.Device dev = window.store.devices().stream().filter(d -> d.name.equals(hosts.get(0))).findFirst().orElse(null);
        boolean linux = dev != null && (dev.os.toLowerCase(Locale.ROOT).contains("linux") || dev.os.toLowerCase(Locale.ROOT).contains("ubuntu"));
        String preview = action.equals("isolate") && Responder.socIp == null ? "(firewall: block everything except the SOC server)"
                : Responder.describe(Responder.commands(action, t, !linux));
        int ok = JOptionPane.showConfirmDialog(this, "<html><body style='width:520px'><b>" + title(action) + "</b><br><br>On: <b>"
                        + esc(String.join(", ", hosts.size() > 8 ? hosts.subList(0, 8) : hosts)) + (hosts.size() > 8 ? " ... (" + hosts.size() + " computers)" : "")
                        + "</b><br>Target: <b>" + (t.isEmpty() ? "-" : esc(t)) + "</b><br><br>Commands that will run there:<br><code>" + esc(preview)
                        + "</code><br><br>" + warning(action) + "<br><br>Do it?</body></html>",
                "Confirm", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        if (ok != JOptionPane.YES_OPTION) return;
        window.setStatus(title(action) + ": sent to " + hosts.size() + " computer(s) ...");
        List<String> answers = new ArrayList<>();
        for (String h : hosts) {
            window.respond(h, action, t, reply -> {
                answers.add(reply);
                if (answers.size() == hosts.size()) {
                    window.setStatus(title(action) + ": done");
                    JTextArea res = new JTextArea(String.join("\n", answers), Math.min(12, answers.size() + 1), 70);
                    res.setEditable(false);
                    res.setLineWrap(true);
                    JOptionPane.showMessageDialog(this, new JScrollPane(res), "Result", JOptionPane.INFORMATION_MESSAGE);
                }
            });
        }
    }

    private static final String ALL = "All connected computers";

    private static String title(String action) {
        return switch (action) {
            case "block_ip" -> "Block an address";
            case "unblock_ip" -> "Unblock an address";
            case "disable_account" -> "Disable an account";
            case "enable_account" -> "Enable an account again";
            case "isolate" -> "Isolate a computer";
            default -> "Release an isolated computer";
        };
    }

    private static String warning(String action) {
        return switch (action) {
            case "isolate" -> "The computer loses its network (internet, shares, e-mail) until you release it; only the SOC server can still reach it.";
            case "disable_account" -> "The user can no longer sign in to that computer until the account is enabled again.";
            case "block_ip" -> "That computer will no longer talk to this address in either direction.";
            default -> "This undoes an earlier response action.";
        };
    }

    // ------------------------------------------------------------------ helpers

    static boolean isIp(String s) {
        return s != null && (s.matches("\\d{1,3}(\\.\\d{1,3}){3}") || (s.contains(":") && s.matches("[0-9a-fA-F:]+")));
    }

    static void browse(String url) {
        try {
            java.awt.Desktop.getDesktop().browse(java.net.URI.create(url));
        } catch (Exception e) {
            JOptionPane.showMessageDialog(null, "Open this address in a browser:\n" + url);
        }
    }

    static String hex(Color c) {
        return String.format("#%06X", (c == null ? Color.BLACK : c).getRGB() & 0xFFFFFF);
    }

    static String esc(String s) {
        return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
