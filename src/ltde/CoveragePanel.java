package ltde;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridLayout;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Tab 6: the MITRE ATT&amp;CK coverage matrix. One column per tactic (the attacker's goals, in attack order); in each
 * column the techniques LTDE can detect, with how many rules cover them (built-in, correlation, Sigma) and how many
 * alerts were seen. Grey = covered, not seen yet; orange/red = seen. Below: every rule with its hits, and buttons to
 * reload the custom Sigma rules from the "rules" folder.
 */
class CoveragePanel extends JPanel {
    private final SocWindow window;
    private final JPanel matrix = new JPanel(new GridLayout(1, Mitre.TACTICS.size(), 4, 0));
    private final JLabel summary = new JLabel();
    private final DefaultTableModel rules = new DefaultTableModel(new Object[]{"Rule", "Kind", "Level", "Tactic", "Technique", "Alerts"}, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }

        @Override public Class<?> getColumnClass(int c) { return c == 5 ? Integer.class : String.class; }
    };
    private String lastKey = "";

    /** One technique cell: which rules cover it and how often it was seen. */
    private static final class Cell {
        String technique;
        int builtIn, sigma, correlation, seen;
    }

    CoveragePanel(SocWindow window) {
        super(new BorderLayout(8, 8));
        this.window = window;
        setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        JButton reload = new JButton("Reload custom Sigma rules");
        reload.setToolTipText("Reads every .yml file in " + Path.of("rules").toAbsolutePath() + " and sends them to all agents");
        reload.addActionListener(e -> {
            List<String> bad = window.reloadRules();
            lastKey = "";
            refresh();
            JOptionPane.showMessageDialog(this, bad.isEmpty() ? window.cluster.customRules.size() + " custom rule file(s) loaded. They are sent to every agent with the next round."
                    : "Some rules could not be loaded:\n" + String.join("\n", bad));
        });
        JButton folder = new JButton("Open rules folder");
        folder.addActionListener(e -> {
            try {
                Path p = Path.of("rules").toAbsolutePath();
                Files.createDirectories(p);
                Desktop.getDesktop().open(p.toFile());
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this, "Rules folder: " + Path.of("rules").toAbsolutePath());
            }
        });
        JPanel top = new JPanel(new BorderLayout());
        top.add(summary, BorderLayout.CENTER);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        buttons.add(folder);
        buttons.add(reload);
        top.add(buttons, BorderLayout.EAST);

        JScrollPane matrixScroll = new JScrollPane(matrix);
        matrixScroll.getHorizontalScrollBar().setUnitIncrement(24);
        matrixScroll.getVerticalScrollBar().setUnitIncrement(24);
        JTable table = new JTable(rules);
        table.setAutoCreateRowSorter(true);
        table.setRowHeight(22);
        int[] widths = {380, 110, 70, 150, 230, 60};
        for (int i = 0; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, matrixScroll, new JScrollPane(table));
        split.setResizeWeight(0.62);
        add(top, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
        refresh();
    }

    /** Rebuilds the matrix and the rule list (only when the rules or the alert counts changed). */
    void refresh() {
        List<Alert> alerts = window.store.allAlerts();
        List<Sigma.Rule> sigma = Sigma.rules();
        String key = alerts.size() + "|" + sigma.size() + "|" + window.cluster.customRules.hashCode();
        if (key.equals(lastKey)) return;
        lastKey = key;

        Map<String, Integer> seenByTechnique = new HashMap<>(), seenByTitle = new HashMap<>();
        for (Alert a : alerts) {
            if (!a.technique.isEmpty()) seenByTechnique.merge(a.technique, 1, Integer::sum);
            seenByTitle.merge(a.title, 1, Integer::sum);
        }
        Map<String, Map<String, Cell>> byTactic = new LinkedHashMap<>();
        for (String t : Mitre.TACTICS) byTactic.put(t, new TreeMap<>());
        rules.setRowCount(0);
        for (Threat t : Threat.values()) {
            Cell c = cell(byTactic, t.tactic, t.technique);
            if (t.isCorrelation()) c.correlation++; else c.builtIn++;
            rules.addRow(new Object[]{t.title, t.isCorrelation() ? "Correlation" : "Built-in", t.severity.name().toLowerCase(),
                    t.tactic, t.technique + " " + Mitre.name(t.technique), seenByTitle.getOrDefault(t.title, 0)});
        }
        for (Sigma.Rule r : sigma) {
            for (String[] m : r.mapping) cell(byTactic, m[0].isEmpty() ? r.tactic : m[0], m[1]).sigma++;
            rules.addRow(new Object[]{r.title, "Sigma (" + r.file + ")", r.level, String.join(", ", r.tactics),
                    String.join(", ", r.techniques), seenByTitle.getOrDefault(r.title, 0)});
        }
        int techniques = 0, tactics = 0;
        matrix.removeAll();
        for (Map.Entry<String, Map<String, Cell>> col : byTactic.entrySet()) {
            JPanel column = new JPanel();
            column.setLayout(new BoxLayout(column, BoxLayout.Y_AXIS));
            JLabel head = new JLabel("<html><div style='width:105px;text-align:center'><b>" + col.getKey() + "</b><br>"
                    + col.getValue().size() + " technique(s)</div></html>");
            head.setOpaque(true);
            head.setBackground(new Color(0x1E293B));
            head.setForeground(Color.WHITE);
            head.setBorder(BorderFactory.createEmptyBorder(6, 4, 6, 4));
            head.setAlignmentX(0f);
            column.add(head);
            if (!col.getValue().isEmpty()) tactics++;
            for (Cell c : col.getValue().values()) {
                techniques++;
                c.seen = seenByTechnique.getOrDefault(c.technique, 0);
                Color bg = c.seen == 0 ? new Color(0x94A3B8) : c.seen < 10 ? new Color(0xEA580C) : new Color(0xDC2626);
                String kinds = (c.builtIn > 0 ? c.builtIn + " built-in " : "") + (c.correlation > 0 ? c.correlation + " correlation " : "")
                        + (c.sigma > 0 ? c.sigma + " Sigma" : "");
                JLabel l = new JLabel("<html><div style='width:105px'><b>" + c.technique + "</b><br>" + Mitre.name(c.technique)
                        + "<br><span style='font-size:9px'>" + kinds.trim() + (c.seen > 0 ? "<br><b>" + c.seen + " alert(s)</b>" : "") + "</span></div></html>");
                l.setOpaque(true);
                l.setBackground(bg);
                l.setForeground(Color.WHITE);
                l.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createEmptyBorder(3, 0, 0, 0),
                        BorderFactory.createEmptyBorder(4, 4, 4, 4)));
                l.setAlignmentX(0f);
                l.setToolTipText(c.technique + " " + Mitre.name(c.technique) + ": " + kinds.trim() + ", seen " + c.seen + " time(s)");
                column.add(l);
            }
            matrix.add(column);
        }
        matrix.setPreferredSize(new Dimension(Mitre.TACTICS.size() * 124, matrix.getPreferredSize().height));
        matrix.revalidate();
        matrix.repaint();
        int custom = window.cluster.customRules.size();
        summary.setText(String.format("<html><b>%d ATT&amp;CK techniques covered in %d of %d tactics</b> by %d built-in, %d correlation and %d Sigma rules"
                        + " (%d custom). Grey = covered, not seen; orange/red = alerts seen.%s</html>", techniques, tactics, Mitre.TACTICS.size(),
                Threat.values().length - 4, 4, sigma.size(), custom,
                Sigma.problems.isEmpty() ? "" : "<br><span style='color:#DC2626'>Rule problems: " + String.join("; ", Sigma.problems) + "</span>"));
    }

    private static Cell cell(Map<String, Map<String, Cell>> byTactic, String tactic, String technique) {
        Map<String, Cell> col = byTactic.getOrDefault(tactic, byTactic.get("Execution"));
        return col.computeIfAbsent(technique, k -> {
            Cell c = new Cell();
            c.technique = k;
            return c;
        });
    }
}
