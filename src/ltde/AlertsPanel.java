package ltde;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.JEditorPane;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Tab 4: the threats found in the logs of the ticked devices. Every alert has a severity (how bad this kind of threat
 * is) and a risk score (how urgent THIS case is). Double-click an alert for everything about it: what happened, why
 * the risk is what it is, the MITRE ATT&amp;CK technique, what to do now, how to prevent it, the evidence logs and
 * response actions.
 */
class AlertsPanel extends JPanel {
    private static final String[] COLUMNS = {"Time", "Severity", "Risk", "Alert", "Device", "Source / account", "MITRE ATT&CK"};
    private final SocWindow window;
    private final JComboBox<String> severity = new JComboBox<>(new String[]{"All severities", "Medium and worse", "High and worse", "Critical only"});
    private final JCheckBox hideHandled = new JCheckBox("Hide handled", true);
    private final JTextField search = new JTextField(16);
    private final JComboBox<String> device = new JComboBox<>();
    private final boolean[] updating = {false};
    private final JLabel summary = new JLabel();
    private final JEditorPane preview = new JEditorPane("text/html", "");
    private final JTable table;
    private List<Alert> rows = new ArrayList<>();
    private Map<Alert, Risk> risks = new HashMap<>();
    private final Model model = new Model();

    /** Builds the tab: filter bar, the alerts table and a short preview of the selected alert. */
    AlertsPanel(SocWindow window) {
        super(new BorderLayout(8, 8));
        this.window = window;
        setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        JPanel filters = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        filters.add(new JLabel("Device"));
        filters.add(device);
        device.addActionListener(e -> { if (!updating[0]) refresh(); });
        filters.add(new JLabel("Show"));
        filters.add(severity);
        filters.add(hideHandled);
        filters.add(new JLabel("Search"));
        filters.add(search);
        JButton open = new JButton("Open details");
        open.addActionListener(e -> openSelected());
        JButton handled = new JButton("Mark as handled");
        handled.setToolTipText("You have dealt with the selected alert(s); they are hidden while 'Hide handled' is ticked");
        handled.addActionListener(e -> markHandled());
        filters.add(open);
        filters.add(handled);
        filters.add(summary);
        severity.addActionListener(e -> refresh());
        hideHandled.addActionListener(e -> refresh());
        search.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { refresh(); }
            public void removeUpdate(DocumentEvent e) { refresh(); }
            public void changedUpdate(DocumentEvent e) { refresh(); }
        });

        table = new JTable(model);
        table.setRowHeight(26);
        table.setAutoCreateRowSorter(true);
        table.getColumnModel().getColumn(1).setCellRenderer(new BadgeRenderer());
        table.getColumnModel().getColumn(2).setCellRenderer(new BadgeRenderer());
        int[] widths = {140, 80, 110, 300, 150, 160, 260};
        for (int i = 0; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.getSelectionModel().addListSelectionListener(e -> showPreview());
        table.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2) openSelected();
            }
        });
        table.getInputMap().put(javax.swing.KeyStroke.getKeyStroke("ENTER"), "open");
        table.getActionMap().put("open", new javax.swing.AbstractAction() {
            @Override public void actionPerformed(java.awt.event.ActionEvent e) { openSelected(); }
        });
        preview.setEditable(false);
        preview.putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, true);
        preview.setFont(UIManager.getFont("Label.font"));
        preview.setText(hint());

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), new JScrollPane(preview));
        split.setResizeWeight(0.72);
        split.setName("tut.alerts");
        add(filters, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
    }

    private static String hint() {
        return "<html><body style='margin:8px; color:#808a99'>Click an alert for a summary. <b>Double-click</b> (or Enter) for all details: "
                + "risk, MITRE ATT&amp;CK, what to do, how to prevent it, the evidence logs and response actions.</body></html>";
    }

    private Alert selectedAlert() {
        int v = table.getSelectedRow();
        if (v < 0) return null;
        int m = table.convertRowIndexToModel(v);
        return m < rows.size() ? rows.get(m) : null;
    }

    private void openSelected() {
        Alert a = selectedAlert();
        if (a != null) AlertDialog.show(window, a);
    }

    private void markHandled() {
        int[] sel = table.getSelectedRows();
        if (sel.length == 0) {
            JOptionPane.showMessageDialog(this, "Select one or more alerts first (Ctrl+click for several).");
            return;
        }
        for (int v : sel) {
            Alert a = rows.get(table.convertRowIndexToModel(v));
            a.status = a.status.open() ? Alert.Status.RESOLVED : Alert.Status.NEW;
            if (window.store.db != null) window.store.db.updateAlert(a);
        }
        window.refreshViews();
    }

    private void showPreview() {
        Alert a = selectedAlert();
        if (a == null) {
            preview.setText(hint());
            return;
        }
        Risk r = risks.getOrDefault(a, window.store.risk(a));
        String fg = AlertDialog.hex(UIManager.getColor("Label.foreground"));
        preview.setText("<html><body style='margin:8px; color:" + fg + "'><b style='font-size:13pt'>" + AlertDialog.esc(a.title) + "</b> &nbsp; "
                + "<span style='color:" + AlertDialog.hex(color(a.severity)) + "'><b>" + a.severity + "</b></span> &middot; risk <b>" + r.score
                + "/100 (" + r.level + ")</b>" + (a.status.open() ? "" : " &middot; handled")
                + "<br><b>What happened:</b> " + AlertDialog.esc(a.explanation)
                + "<br><b>What to do:</b> " + AlertDialog.esc(a.advice)
                + "<br><b>ATT&amp;CK:</b> " + AlertDialog.esc(a.tactic.isEmpty() ? "-" : a.tactic + " / " + a.techniqueLabel())
                + "<br><span style='color:#808a99'>Double-click for the full details, mitigations and evidence.</span></body></html>");
        preview.setCaretPosition(0);
    }

    /** Reloads the alerts that match the filters from the Store and updates the summary. */
    void refresh() {
        Alert keep = selectedAlert();
        String only = DevicesPanel.syncDeviceChooser(device, window.store, updating);
        rows = window.store.alerts(Threat.Severity.values()[severity.getSelectedIndex()], search.getText(), only,
                hideHandled.isSelected() ? "open" : null);
        Map<String, Integer> repeats = window.store.repeatCounts();
        risks = new HashMap<>();
        for (Alert a : rows) risks.put(a, Risk.of(a, repeats.getOrDefault(a.device + "|" + a.title, 1)));
        model.fireTableDataChanged();
        if (keep != null) {
            int i = rows.indexOf(keep);
            if (i >= 0) {
                int v = table.convertRowIndexToView(i);
                table.setRowSelectionInterval(v, v);
            }
        }
        int[] bySeverity = new int[4];
        for (Alert a : rows) bySeverity[a.severity.ordinal()]++;
        summary.setText(String.format("   %,d alerts:  %d critical,  %d high,  %d medium,  %d low",
                rows.size(), bySeverity[3], bySeverity[2], bySeverity[1], bySeverity[0]));
    }

    /** Colour of a severity: green = low, yellow = medium, orange = high, red = critical. */
    static Color color(Threat.Severity s) {
        return switch (s) {
            case LOW -> new Color(0x16A34A);
            case MEDIUM -> new Color(0xCA8A04);
            case HIGH -> new Color(0xEA580C);
            case CRITICAL -> new Color(0xDC2626);
        };
    }

    /** Risk shown in the table; sorts by its number. */
    record RiskCell(Risk r) implements Comparable<RiskCell> {
        @Override public int compareTo(RiskCell o) { return Integer.compare(r.score, o.r.score); }

        @Override public String toString() { return r.score + "  " + r.level; }
    }

    private class Model extends AbstractTableModel {
        @Override public int getRowCount() { return rows.size(); }

        @Override public int getColumnCount() { return COLUMNS.length; }

        @Override public String getColumnName(int c) { return COLUMNS[c]; }

        @Override public Class<?> getColumnClass(int c) {
            return switch (c) {
                case 1 -> Threat.Severity.class;
                case 2 -> RiskCell.class;
                default -> String.class;
            };
        }

        @Override
        public Object getValueAt(int r, int c) {
            Alert a = rows.get(r);
            return switch (c) {
                case 0 -> SocWindow.time(a.time);
                case 1 -> a.severity;
                case 2 -> new RiskCell(risks.get(a));
                case 3 -> a.status.open() ? a.title : a.title + "  (handled)";
                case 4 -> a.device;
                case 5 -> a.who;
                default -> a.technique.isEmpty() ? "-" : a.techniqueLabel() + " (" + a.tactic + ")";
            };
        }
    }

    /** Coloured badge for the severity and risk columns. */
    private static class BadgeRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int r, int c) {
            super.getTableCellRendererComponent(t, v, sel, focus, r, c);
            setHorizontalAlignment(CENTER);
            setFont(getFont().deriveFont(java.awt.Font.BOLD));
            Color bg = v instanceof Threat.Severity s ? color(s) : v instanceof RiskCell rc && rc.r() != null ? rc.r().color() : null;
            if (bg != null) {
                setBackground(bg);
                setForeground(Color.WHITE);
            }
            return this;
        }
    }
}
