package ltde;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.UIManager;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.RenderingHints;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/** Tab 1: the SOC dashboard - the most important numbers and the latest alerts at a glance. */
class OverviewPanel extends JPanel {
    private final SocWindow window;
    private final JLabel devices = big(), logs = big(), alerts = big(), serious = big();
    private final JLabel devicesSub = small(), logsSub = small(), alertsSub = small(), seriousSub = small();
    private final JPanel latest = new JPanel();
    private final Bars byType = new Bars("Alerts by type");
    private final Bars byDevice = new Bars("Logs per device");

    /** Builds the dashboard: four number cards, the latest-alerts list and two bar charts. */
    OverviewPanel(SocWindow window) {
        super(new BorderLayout(12, 12));
        this.window = window;
        setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        JPanel cards = new JPanel(new GridLayout(1, 4, 12, 0));
        cards.setName("tut.overview");
        cards.add(card("Devices", devices, devicesSub, new Color(0x2563EB)));
        cards.add(card("Logs collected", logs, logsSub, new Color(0x059669)));
        cards.add(card("Alerts", alerts, alertsSub, new Color(0xEA580C)));
        cards.add(card("Critical / high", serious, seriousSub, new Color(0xDC2626)));

        latest.setLayout(new BoxLayout(latest, BoxLayout.Y_AXIS));
        JPanel latestBox = new JPanel(new BorderLayout(0, 8));
        latestBox.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createTitledBorder("Latest alerts"),
                BorderFactory.createEmptyBorder(4, 8, 8, 8)));
        latestBox.add(latest, BorderLayout.CENTER);
        JButton open = new JButton("Open the Alerts tab");
        open.addActionListener(e -> window.tabs.setSelectedIndex(3));
        JPanel openRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        openRow.add(open);
        latestBox.add(openRow, BorderLayout.SOUTH);

        JPanel charts = new JPanel(new GridLayout(2, 1, 0, 12));
        charts.add(byType);
        charts.add(byDevice);
        JPanel middle = new JPanel(new GridLayout(1, 2, 12, 0));
        middle.add(latestBox);
        middle.add(charts);

        add(cards, BorderLayout.NORTH);
        add(middle, BorderLayout.CENTER);
    }

    /** Recomputes all numbers, the latest alerts and the bar charts from the Store. */
    void refresh() {
        List<Store.Device> devs = window.store.devices();
        List<Alert> all = window.store.alerts(Threat.Severity.LOW, "");
        long connected = devs.stream().filter(d -> !"Imported file".equals(d.role)).count();
        long ticked = devs.stream().filter(d -> d.selected).count();
        devices.setText(String.valueOf(connected));
        devicesSub.setText(window.cluster.size + " MPI processes, " + ticked + " device(s) ticked");
        logs.setText(String.format("%,d", window.store.totalEvents()));
        logsSub.setText("from the ticked devices, newest kept in memory");
        alerts.setText(String.format("%,d", all.size()));
        Map<Threat.Severity, Integer> bySeverity = new EnumMap<>(Threat.Severity.class);
        Map<Threat, Integer> types = new EnumMap<>(Threat.class);
        for (Alert a : all) {
            bySeverity.merge(a.threat.severity, 1, Integer::sum);
            types.merge(a.threat, 1, Integer::sum);
        }
        alertsSub.setText(bySeverity.getOrDefault(Threat.Severity.MEDIUM, 0) + " medium, " + bySeverity.getOrDefault(Threat.Severity.LOW, 0) + " low");
        int crit = bySeverity.getOrDefault(Threat.Severity.CRITICAL, 0), high = bySeverity.getOrDefault(Threat.Severity.HIGH, 0);
        serious.setText(String.valueOf(crit + high));
        serious.setForeground(crit + high > 0 ? new Color(0xDC2626) : UIManager.getColor("Label.foreground"));
        seriousSub.setText(crit + " critical, " + high + " high" + (crit + high > 0 ? " - check them first" : " - all good"));

        latest.removeAll();
        if (all.isEmpty()) latest.add(new JLabel("No alerts yet. LTDE keeps checking the logs of the ticked devices."));
        for (Alert a : all.subList(0, Math.min(9, all.size()))) {
            String color = String.format("#%06X", AlertsPanel.color(a.threat.severity).getRGB() & 0xFFFFFF);
            JLabel row = new JLabel("<html><span style='color:" + color + "'><b>" + a.threat.severity + "</b></span> &nbsp;"
                    + a.threat.title + " <span style='color:gray'>&middot; " + a.device + " &middot; " + SocWindow.time(a.time) + "</span></html>");
            row.setBorder(BorderFactory.createEmptyBorder(3, 0, 3, 0));
            latest.add(row);
        }
        latest.revalidate();
        latest.repaint();

        List<Object[]> typeBars = new ArrayList<>();
        types.entrySet().stream().sorted(Map.Entry.<Threat, Integer>comparingByValue().reversed())
                .forEach(e -> typeBars.add(new Object[]{e.getKey().title, e.getValue(), AlertsPanel.color(e.getKey().severity)}));
        byType.set(typeBars);
        List<Object[]> deviceBars = new ArrayList<>();
        for (Store.Device d : devs) deviceBars.add(new Object[]{d.name, (int) d.events, new Color(0x2563EB)});
        byDevice.set(deviceBars);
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
        l.setFont(l.getFont().deriveFont(Font.BOLD, 26f));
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
        private final String title;
        private List<Object[]> rows = new ArrayList<>();

        Bars(String title) {
            this.title = title;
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
