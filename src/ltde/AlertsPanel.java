package ltde;

import javax.swing.BorderFactory;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.List;

/** Tab 3: detected threats of the ticked devices, with an explanation and advice for each. */
class AlertsPanel extends JPanel {
    private static final String[] COLUMNS = {"Time", "Device", "Severity", "Threat", "Who", "Details"};
    private final SocWindow window;
    private final JComboBox<String> severity = new JComboBox<>(new String[]{"All severities", "Medium and worse", "High and worse", "Critical only"});
    private final JTextField search = new JTextField(16);
    private final JComboBox<String> device = new JComboBox<>();
    private final boolean[] updating = {false};
    private final JLabel summary = new JLabel();
    private final JTextArea detail = new JTextArea("Click an alert to see what it means and what to do.");
    private List<Alert> rows = new ArrayList<>();
    private final Model model = new Model();

    /** Builds the tab: filter bar (device, severity, search), the alerts table and the explanation box below it. */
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
        filters.add(new JLabel("Search"));
        filters.add(search);
        filters.add(summary);
        severity.addActionListener(e -> refresh());
        search.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { refresh(); }
            public void removeUpdate(DocumentEvent e) { refresh(); }
            public void changedUpdate(DocumentEvent e) { refresh(); }
        });

        JTable table = new JTable(model);
        table.setRowHeight(26);
        table.getColumnModel().getColumn(2).setCellRenderer(new SeverityRenderer());
        int[] widths = {140, 150, 80, 230, 140, 600};
        for (int i = 0; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.getSelectionModel().addListSelectionListener(e -> {
            int r = table.getSelectedRow();
            if (r < 0 || r >= rows.size()) return;
            Alert a = rows.get(r);
            detail.setText(a.threat.severity + ": " + a.threat.title + "\n\nWhat it means: " + a.threat.explanation
                    + "\nWhat to do: " + a.threat.advice + "\n\nDevice: " + a.device + "    Who: " + a.who
                    + "    Time: " + SocWindow.time(a.time) + "\nEvidence: " + a.details);
            detail.setCaretPosition(0);
        });
        detail.setEditable(false);
        detail.setLineWrap(true);
        detail.setWrapStyleWord(true);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), new JScrollPane(detail));
        split.setResizeWeight(0.75);
        split.setName("tut.alerts");
        add(filters, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
    }

    /** Reloads the alerts that match the filters from the Store and updates the severity summary. */
    void refresh() {
        String only = DevicesPanel.syncDeviceChooser(device, window.store, updating);
        rows = window.store.alerts(Threat.Severity.values()[severity.getSelectedIndex()], search.getText(), only);
        model.fireTableDataChanged();
        int[] bySeverity = new int[4];
        for (Alert a : rows) bySeverity[a.threat.severity.ordinal()]++;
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

    private class Model extends AbstractTableModel {
        @Override public int getRowCount() { return rows.size(); }

        @Override public int getColumnCount() { return COLUMNS.length; }

        @Override public String getColumnName(int c) { return COLUMNS[c]; }

        @Override
        public Object getValueAt(int r, int c) {
            Alert a = rows.get(r);
            return switch (c) {
                case 0 -> SocWindow.time(a.time);
                case 1 -> a.device;
                case 2 -> a.threat.severity;
                case 3 -> a.threat.title;
                case 4 -> a.who;
                default -> a.details;
            };
        }
    }

    private static class SeverityRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int r, int c) {
            super.getTableCellRendererComponent(t, v, sel, focus, r, c);
            setHorizontalAlignment(CENTER);
            setFont(getFont().deriveFont(java.awt.Font.BOLD));
            if (v instanceof Threat.Severity s) {
                setBackground(color(s));
                setForeground(Color.WHITE);
            }
            return this;
        }
    }
}
