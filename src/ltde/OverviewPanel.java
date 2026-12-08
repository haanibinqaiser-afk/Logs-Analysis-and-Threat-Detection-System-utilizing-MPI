package ltde;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.UIManager;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Tab 1: the SOC dashboard. Answers "are we OK, and what should I do first?": a security status, the open alerts
 * ranked by risk (click one to open it), the attack stages seen (MITRE ATT&amp;CK tactics), the most targeted devices,
 * and a one-click incident report.
 */
class OverviewPanel extends JPanel {
    private final SocWindow window;
    private final JLabel status = big(), devices = big(), logs = big(), open = big();
    private final JLabel statusSub = small(), devicesSub = small(), logsSub = small(), openSub = small();
    private final JPanel statusCard;
    private final JPanel attention = new JPanel();
    private final OverviewPanel.Bars byStage = new Bars("Attack stages seen (MITRE ATT&CK tactics)");
    private final OverviewPanel.Bars byDevice = new Bars("Most targeted devices (open alerts)");

    /** Builds the dashboard: four cards, the "needs your attention" list and two charts. */
    OverviewPanel(SocWindow window) {
        super(new BorderLayout(12, 12));
        this.window = window;
        setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        JPanel cards = new JPanel(new GridLayout(1, 4, 12, 0));
        cards.setName("tut.overview");
        statusCard = card("Security status", status, statusSub, new Color(0x16A34A));
        cards.add(statusCard);
        cards.add(card("Open alerts", open, openSub, new Color(0xEA580C)));
        cards.add(card("Devices monitored", devices, devicesSub, new Color(0x2563EB)));
        cards.add(card("Logs analysed", logs, logsSub, new Color(0x059669)));

        attention.setLayout(new BoxLayout(attention, BoxLayout.Y_AXIS));
        JPanel attentionBox = new JPanel(new BorderLayout(0, 8));
        attentionBox.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createTitledBorder("Needs your attention (highest risk first - click to open)"),
                BorderFactory.createEmptyBorder(4, 8, 8, 8)));
        JScrollPane scroll = new JScrollPane(attention);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        attentionBox.add(scroll, BorderLayout.CENTER);
        JButton alertsTab = new JButton("All alerts");
        alertsTab.addActionListener(e -> window.tabs.setSelectedIndex(3));
        JButton report = new JButton("Create incident report");
        report.setToolTipText("A report of the current situation (for a manager or a teacher): open alerts, ATT&CK, what to do, recommendations");
        report.putClientProperty("FlatLaf.style", "background: #2563EB; foreground: #FFFFFF; borderWidth: 0");
        report.addActionListener(e -> Report.create(window));
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        buttons.add(report);
        buttons.add(alertsTab);
        attentionBox.add(buttons, BorderLayout.SOUTH);

        JPanel charts = new JPanel(new GridLayout(2, 1, 0, 12));
        charts.add(byStage);
        charts.add(byDevice);
        JPanel middle = new JPanel(new GridLayout(1, 2, 12, 0));
        middle.add(attentionBox);
        middle.add(charts);

        add(cards, BorderLayout.NORTH);
        add(middle, BorderLayout.CENTER);
    }

    /** Recomputes the status, numbers, attention list and charts from the Store. */
    void refresh() {
        List<Store.Device> devs = window.store.devices();
        List<Alert> openAlerts = window.store.alerts(Threat.Severity.LOW, "", null, "open");
        Map<String, Integer> repeats = window.store.repeatCounts();
        Map<Alert, Risk> risk = new HashMap<>();
        for (Alert a : openAlerts) risk.put(a, Risk.of(a, repeats.getOrDefault(a.device + "|" + a.title, 1)));
        List<Alert> ranked = new ArrayList<>(openAlerts);
        ranked.sort(Comparator.comparingInt((Alert a) -> risk.get(a).score).reversed().thenComparing(a -> -a.time));

        // security status: decided by the highest risk among the open alerts
        int top = ranked.isEmpty() ? 0 : risk.get(ranked.get(0)).score;
        long serious = ranked.stream().filter(a -> risk.get(a).score >= 65).count();
        Color c;
        if (top >= 85) {
            status.setText("Possible intrusion");
            statusSub.setText(serious + " high-risk alert(s) - start with the first one below");
            c = new Color(0xDC2626);
        } else if (top >= 65) {
            status.setText("At risk");
            statusSub.setText(serious + " high-risk alert(s) to check");
            c = new Color(0xEA580C);
        } else if (top >= 40) {
            status.setText("Needs attention");
            statusSub.setText("some medium-risk activity - have a look when you can");
            c = new Color(0xCA8A04);
        } else {
            status.setText("All clear");
            statusSub.setText(openAlerts.isEmpty() ? "no open alerts" : "only low-risk activity");
            c = new Color(0x16A34A);
        }
        status.setForeground(c);
        statusCard.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(0, 4, 0, 0, c),
                BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(new Color(128, 128, 128, 60)),
                        BorderFactory.createEmptyBorder(8, 12, 8, 12))));

        int[] bySev = new int[4];
        for (Alert a : openAlerts) bySev[a.severity.ordinal()]++;
        open.setText(String.format("%,d", openAlerts.size()));
        openSub.setText(bySev[3] + " critical, " + bySev[2] + " high, " + bySev[1] + " medium, " + bySev[0] + " low");
        long connected = devs.stream().filter(d -> !"Imported file".equals(d.role)).count();
        long offline = devs.stream().filter(d -> "Offline".equals(d.health)).count();
        devices.setText(String.valueOf(connected));
        devicesSub.setText(window.cluster.size + " MPI processes" + (offline > 0 ? ", " + offline + " offline" : ", all online"));
        logs.setText(String.format("%,d", window.store.totalEvents()));
        logsSub.setText("checked by " + Sigma.rules().size() + " Sigma + " + Threat.values().length + " built-in rules");

        attention.removeAll();
        if (ranked.isEmpty()) {
            JLabel ok = new JLabel("<html>Nothing needs your attention. LTDE keeps checking the logs of every device.<br><br>"
                    + "Tip: double-click any line in the <b>Logs</b> tab to see everything about it.</html>");
            attention.add(ok);
        }
        for (Alert a : ranked.subList(0, Math.min(10, ranked.size()))) attention.add(row(a, risk.get(a)));
        attention.revalidate();
        attention.repaint();

        // attack stages, in the order of an attack
        Map<String, Integer> stages = new HashMap<>();
        Map<String, Integer> targets = new HashMap<>();
        for (Alert a : openAlerts) {
            if (!a.tactic.isEmpty()) stages.merge(a.tactic, 1, Integer::sum);
            for (String d : a.device.split(", ")) targets.merge(d, 1, Integer::sum);
        }
        List<Object[]> stageBars = new ArrayList<>();
        for (String t : Mitre.TACTICS) {
            Integer n = stages.get(t);
            if (n != null) stageBars.add(new Object[]{(Mitre.TACTICS.indexOf(t) + 1) + ". " + t, n, new Color(0x7C3AED)});
        }
        byStage.set(stageBars);
        List<Object[]> deviceBars = new ArrayList<>();
        targets.entrySet().stream().sorted(Map.Entry.<String, Integer>comparingByValue().reversed()).limit(10)
                .forEach(e -> deviceBars.add(new Object[]{e.getKey(), e.getValue(), new Color(0xEA580C)}));
        byDevice.set(deviceBars);
    }

    /** One clickable line of the attention list: risk badge, title, where, and what to do. */
    private JPanel row(Alert a, Risk r) {
        JPanel p = new JPanel(new BorderLayout(10, 0));
        p.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, new Color(128, 128, 128, 50)),
                BorderFactory.createEmptyBorder(6, 2, 6, 2)));
        JLabel badge = new JLabel(String.valueOf(r.score), JLabel.CENTER);
        badge.setOpaque(true);
        badge.setBackground(r.color());
        badge.setForeground(Color.WHITE);
        badge.setFont(badge.getFont().deriveFont(Font.BOLD, 15f));
        badge.setPreferredSize(new Dimension(46, 40));
        badge.setToolTipText("Risk " + r.score + "/100 (" + r.level + ")");
        String advice = a.advice.length() > 110 ? a.advice.substring(0, 107) + "..." : a.advice;
        JLabel text = new JLabel("<html><b>" + AlertDialog.esc(a.title) + "</b> <span style='color:gray'>&middot; " + AlertDialog.esc(a.device)
                + (a.who.equals("-") ? "" : " &middot; " + AlertDialog.esc(a.who)) + " &middot; " + SocWindow.time(a.time) + "</span><br>"
                + "<span style='color:gray'>" + AlertDialog.esc(advice) + "</span></html>");
        p.add(badge, BorderLayout.WEST);
        p.add(text, BorderLayout.CENTER);
        p.setMaximumSize(new Dimension(Integer.MAX_VALUE, 60));
        p.setAlignmentX(LEFT_ALIGNMENT);
        p.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        p.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) { AlertDialog.show(window, a); }

            @Override public void mouseEntered(MouseEvent e) { p.setBackground(UIManager.getColor("Table.selectionInactiveBackground")); }

            @Override public void mouseExited(MouseEvent e) { p.setBackground(UIManager.getColor("Panel.background")); }
        });
        return p;
    }

    /** One number card: coloured bar on the left, small title, big value and a line of detail. */
    private static JPanel card(String title, JLabel value, JLabel sub, Color accent) {
        JPanel c = new JPanel(new BorderLayout(0, 2));
        c.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(0, 4, 0, 0, accent),
                BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(new Color(128, 128, 128, 60)),
                        BorderFactory.createEmptyBorder(8, 12, 8, 12))));
        JLabel t = new JLabel(title.toUpperCase());
        t.setFont(t.getFont().deriveFont(Font.BOLD, 11f));
        t.setForeground(Color.GRAY);
        c.add(t, BorderLayout.NORTH);
        c.add(value, BorderLayout.CENTER);
        c.add(sub, BorderLayout.SOUTH);
        return c;
    }

    /** Label for a big number. */
    private static JLabel big() {
        JLabel l = new JLabel("-");
        l.setFont(l.getFont().deriveFont(Font.BOLD, 24f));
        return l;
    }

    /** Grey label for the detail line under a number. */
    private static JLabel small() {
        JLabel l = new JLabel(" ");
        l.setForeground(Color.GRAY);
        return l;
    }

    /** Simple horizontal bar chart: rows of {label, value, colour}. */
    static class Bars extends JPanel {
        private List<Object[]> rows = new ArrayList<>();

        Bars(String title) {
            setPreferredSize(new Dimension(400, 180));
            setBorder(BorderFactory.createTitledBorder(title));
        }

        void set(List<Object[]> r) {
            rows = r;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g0) {
            super.paintComponent(g0);
            Graphics2D g = (Graphics2D) g0;
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setColor(UIManager.getColor("Label.foreground"));
            if (rows.isEmpty()) {
                g.drawString("Nothing yet", 14, 40);
                return;
            }
            int max = 1;
            for (Object[] r : rows) max = Math.max(max, (Integer) r[1]);
            int top = 26, rowH = Math.max(14, Math.min(24, (getHeight() - top - 10) / rows.size()));
            int labelW = Math.min(220, getWidth() / 2), barX = 14 + labelW, barMax = getWidth() - barX - 60;
            for (int i = 0; i < rows.size() && top + (i + 1) * rowH < getHeight(); i++) {
                Object[] r = rows.get(i);
                int y = top + i * rowH;
                String label = (String) r[0];
                while (g.getFontMetrics().stringWidth(label) > labelW - 8 && label.length() > 4) label = label.substring(0, label.length() - 2);
                g.setColor(UIManager.getColor("Label.foreground"));
                g.drawString(label, 14, y + rowH - 6);
                int w = (int) Math.max(2, (double) (Integer) r[1] / max * barMax);
                g.setColor((Color) r[2]);
                g.fillRoundRect(barX, y + 3, w, rowH - 6, 6, 6);
                g.setColor(UIManager.getColor("Label.foreground"));
                g.drawString(String.format("%,d", (Integer) r[1]), barX + w + 6, y + rowH - 6);
            }
        }
    }
}
