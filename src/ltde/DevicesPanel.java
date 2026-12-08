package ltde;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.table.AbstractTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.List;

/** Tab 1: the devices in the MPI job. Tick the devices whose logs you want to see (one, a few or all). */
class DevicesPanel extends JPanel {
    private static final String[] COLUMNS = {"Show", "Device", "Health", "IP address", "Operating system", "Cores", "MPI ranks", "Role",
            "Status", "Log sources being read", "Logs", "Alerts", "Answer ms", "Last update"};
    private final SocWindow window;
    private List<Store.Device> rows = new ArrayList<>();
    private final Model model = new Model();

    /** Builds the tab: help text, the Select all / Select none buttons and the devices table. */
    DevicesPanel(SocWindow window) {
        super(new BorderLayout(8, 8));
        this.window = window;
        setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        JLabel help = new JLabel("<html>Every computer in the MPI job is one device. <b>Tick the devices whose logs you want to see</b> "
                + "(one, a few or all) - only ticked devices are asked for new logs. New logs are fetched at the interval chosen in "
                + "the header (<b>Update every</b>) while live monitoring is on. <b>Log sources</b> shows exactly which logs each device reads.</html>");
        JButton all = new JButton("Select all");
        all.addActionListener(e -> { window.store.selectAll(true); window.refreshViews(); });
        JButton none = new JButton("Select none");
        none.addActionListener(e -> { window.store.selectAll(false); window.refreshViews(); });
        JButton restart = new JButton("Restart cluster");
        restart.setToolTipText("Stop and start the MPI job again - re-adds agents that were offline and came back");
        restart.addActionListener(e -> window.restartCluster());
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        buttons.add(all);
        buttons.add(none);
        buttons.add(restart);
        buttons.add(new javax.swing.JLabel("   Health: Online = answered the last round; Slow = late or silent once; Offline = silent twice "
                + "(LTDE keeps working without it; it comes back by itself when it answers again)."));
        JPanel top = new JPanel(new BorderLayout(0, 8));
        top.add(help, BorderLayout.NORTH);
        top.add(buttons, BorderLayout.SOUTH);

        JTable table = new JTable(model);
        table.setRowHeight(28);
        int[] widths = {45, 140, 110, 100, 150, 45, 60, 120, 220, 380, 60, 50, 70, 130};
        for (int i = 0; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.getColumnModel().getColumn(2).setCellRenderer(new javax.swing.table.DefaultTableCellRenderer() {
            @Override
            public java.awt.Component getTableCellRendererComponent(javax.swing.JTable t, Object v, boolean sel, boolean f, int r, int c) {
                super.getTableCellRendererComponent(t, v, sel, f, r, c);
                String s = String.valueOf(v);
                if (!sel) setForeground(s.startsWith("Online") ? new java.awt.Color(0x16A34A) : s.startsWith("Slow") ? new java.awt.Color(0xD97706)
                        : s.startsWith("Offline") ? new java.awt.Color(0xDC2626) : t.getForeground());
                setFont(getFont().deriveFont(java.awt.Font.BOLD));
                return this;
            }
        });
        add(top, BorderLayout.NORTH);
        JScrollPane scroll = new JScrollPane(table);
        scroll.setName("tut.devices");
        add(scroll, BorderLayout.CENTER);
        refresh();
    }

    /** Reloads the device rows (status, log sources, counts, last update) from the Store. */
    void refresh() {
        rows = window.store.devices();
        model.fireTableDataChanged();
    }

    public static final String ALL = "All ticked devices";

    /**
     * Keeps a device drop-down (used on the Logs and Alerts tabs) in step with the device list.
     * Returns the chosen device, or null for "All ticked devices".
     */
    static String syncDeviceChooser(javax.swing.JComboBox<String> box, Store store, boolean[] updating) {
        List<String> names = new ArrayList<>(List.of(ALL));
        for (Store.Device d : store.devices()) names.add(d.name);
        boolean same = box.getItemCount() == names.size();
        for (int i = 0; same && i < names.size(); i++) same = names.get(i).equals(box.getItemAt(i));
        if (!same) {
            Object keep = box.getSelectedItem();
            updating[0] = true;
            box.removeAllItems();
            names.forEach(box::addItem);
            box.setSelectedItem(keep != null && names.contains(keep) ? keep : ALL);
            updating[0] = false;
        }
        Object sel = box.getSelectedItem();
        return sel == null || ALL.equals(sel) ? null : sel.toString();
    }

    private class Model extends AbstractTableModel {
        @Override public int getRowCount() { return rows.size(); }

        @Override public int getColumnCount() { return COLUMNS.length; }

        @Override public String getColumnName(int c) { return COLUMNS[c]; }

        @Override public Class<?> getColumnClass(int c) { return c == 0 ? Boolean.class : c == 10 || c == 11 ? Long.class : String.class; }

        @Override public boolean isCellEditable(int r, int c) { return c == 0; }

        @Override
        public Object getValueAt(int r, int c) {
            Store.Device d = rows.get(r);
            return switch (c) {
                case 0 -> d.selected;
                case 1 -> d.name;
                case 2 -> d.health;
                case 3 -> d.ip;
                case 4 -> d.os;
                case 5 -> d.cores == 0 ? "-" : String.valueOf(d.cores);
                case 6 -> d.ranks;
                case 7 -> d.role;
                case 8 -> d.status;
                case 9 -> d.sources;
                case 10 -> d.events;
                case 11 -> d.alerts;
                case 12 -> d.responseMs < 0 ? "-" : String.valueOf(d.responseMs);
                default -> d.lastSeen == 0 ? "-" : SocWindow.time(d.lastSeen);
            };
        }

        @Override
        public void setValueAt(Object v, int r, int c) {
            window.store.select(rows.get(r).name, (Boolean) v);
            window.refreshViews();
        }
    }
}
