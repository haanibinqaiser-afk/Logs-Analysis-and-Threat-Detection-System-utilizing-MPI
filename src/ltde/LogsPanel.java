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

/** Tab 2: the actual log lines of the ticked devices, newest first, updated live. */
class LogsPanel extends JPanel {
    private static final String[] COLUMNS = {"Time", "Device", "Source", "Level", "Event", "Message"};
    private static final int MAX_ROWS = Integer.MAX_VALUE;   // no limit: JTable only draws the rows on screen
    private final SocWindow window;
    private final JComboBox<String> level = new JComboBox<>(new String[]{"All levels", "Warnings and worse", "Errors and worse", "Critical only"});
    private final JTextField search = new JTextField(18);
    private final JComboBox<String> device = new JComboBox<>();
    private final boolean[] updating = {false};
    private final JLabel count = new JLabel();
    private final JTextArea detail = new JTextArea("Click a log line to see all of it.");
    private List<LogEvent> rows = new ArrayList<>();
    private final Model model = new Model();

    /** Builds the tab: filter bar (device, level, search), the logs table and the box that shows a whole log line. */
    LogsPanel(SocWindow window) {
        super(new BorderLayout(8, 8));
        this.window = window;
        setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        JPanel filters = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        filters.setName("tut.logfilters");
        filters.add(new JLabel("Device"));
        filters.add(device);
        device.addActionListener(e -> { if (!updating[0]) refresh(); });
        filters.add(new JLabel("Show"));
        filters.add(level);
        filters.add(new JLabel("Search"));
        filters.add(search);
        filters.add(count);
        level.addActionListener(e -> refresh());
        search.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { refresh(); }
            public void removeUpdate(DocumentEvent e) { refresh(); }
            public void changedUpdate(DocumentEvent e) { refresh(); }
        });

        JTable table = new JTable(model);
        table.setRowHeight(24);
        table.getColumnModel().getColumn(3).setCellRenderer(new LevelRenderer());
        int[] widths = {140, 130, 100, 80, 70, 700};
        for (int i = 0; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.getSelectionModel().addListSelectionListener(e -> {
            int r = table.getSelectedRow();
            if (r < 0 || r >= rows.size()) return;
            LogEvent ev = rows.get(r);
            detail.setText(SocWindow.time(ev.time) + "   " + ev.device + "   " + ev.source + "   " + ev.level + "   event " + ev.eventId
                    + (ev.ip != null ? "   address " + ev.ip : "") + (ev.user != null ? "   user " + ev.user : "") + "\n\n" + ev.message);
            detail.setCaretPosition(0);
        });
        detail.setEditable(false);
        detail.setLineWrap(true);
        detail.setWrapStyleWord(true);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), new JScrollPane(detail));
        split.setResizeWeight(0.8);
        add(filters, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
    }

    /** Reloads the logs that match the filters from the Store (newest first, no limit). */
    void refresh() {
        LogEvent.Level min = LogEvent.Level.values()[level.getSelectedIndex()];
        long[] total = new long[1];
        String only = DevicesPanel.syncDeviceChooser(device, window.store, updating);
        rows = window.store.logs(min, search.getText(), MAX_ROWS, total, only);
        model.fireTableDataChanged();
        count.setText(String.format("   %,d matching log lines (newest first)", total[0]));
    }

    /** Colour of a level: grey = info, orange = warning, red = error, dark red = critical. */
    static Color color(LogEvent.Level l) {
        return switch (l) {
            case INFO -> new Color(0x64748B);
            case WARNING -> new Color(0xD97706);
            case ERROR -> new Color(0xDC2626);
            case CRITICAL -> new Color(0x7F1D1D);
        };
    }

    private class Model extends AbstractTableModel {
        @Override public int getRowCount() { return rows.size(); }

        @Override public int getColumnCount() { return COLUMNS.length; }

        @Override public String getColumnName(int c) { return COLUMNS[c]; }

        @Override
        public Object getValueAt(int r, int c) {
            LogEvent e = rows.get(r);
            return switch (c) {
                case 0 -> SocWindow.time(e.time);
                case 1 -> e.device;
                case 2 -> e.source;
                case 3 -> e.level;
                case 4 -> e.eventId;
                default -> e.message;
            };
        }
    }

    private static class LevelRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(javax.swing.JTable t, Object v, boolean sel, boolean focus, int r, int c) {
            super.getTableCellRendererComponent(t, v, sel, focus, r, c);
            if (!sel && v instanceof LogEvent.Level l) setForeground(color(l));
            setFont(getFont().deriveFont(java.awt.Font.BOLD));
            return this;
        }
    }
}
