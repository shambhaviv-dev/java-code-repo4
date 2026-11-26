import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JTextPane;
import javax.swing.ListCellRenderer;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SwingConstants;
import javax.swing.UIManager;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableRowSorter;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Modern dark-themed Swing GUI for Automatic MITRE ATT&CK Technique Extraction
 * from Threat Intelligence Reports.
 */
public class MitreExtractorFrame extends JFrame {

    // Color palette inspired by SOC dashboards and the project's dark olive-charcoal & amber theme
    private static final Color BG_DARK = new Color(16, 20, 20);
    private static final Color BG_SURFACE = new Color(24, 30, 30);
    private static final Color BG_CARD = new Color(31, 38, 38);
    private static final Color BORDER_SUBTLE = new Color(52, 63, 63);
    private static final Color TEXT_PRIMARY = new Color(238, 242, 240);
    private static final Color TEXT_SECONDARY = new Color(156, 170, 165);
    private static final Color ACCENT_AMBER = new Color(224, 159, 48);
    private static final Color ACCENT_EMERALD = new Color(52, 211, 153);
    private static final Color ACCENT_BLUE = new Color(96, 165, 250);
    private static final Color ACCENT_RED = new Color(239, 68, 68);

    private final List<AttackTechnique> techniques;
    private final List<ThreatReport> reports;
    private final MitreExtractionEngine engine;

    private JList<ThreatReport> reportList;
    private DefaultListModel<ThreatReport> reportListModel;
    private JTextPane reportTextPane;
    private JLabel reportMetaLabel;

    private JLabel statKbLabel;
    private JLabel statReportsLabel;
    private JLabel statExtractedLabel;
    private JLabel statIocLabel;
    private JLabel statF1Label;
    private JLabel statusLabel;

    private DefaultTableModel matchesTableModel;
    private JTable matchesTable;
    private TableRowSorter<DefaultTableModel> matchesSorter;
    private JTextField searchField;
    private JComboBox<String> tacticFilterCombo;
    private JTextArea evidenceDetailArea;

    private TacticHeatmapPanel heatmapPanel;
    private DefaultTableModel iocTableModel;
    private DefaultTableModel benchmarkTableModel;
    private JLabel benchmarkSummaryLabel;
    private DefaultTableModel kbTableModel;

    private ThreatReport currentReport;
    private MitreExtractionEngine.AnalysisResult currentResult;

    public MitreExtractorFrame(List<AttackTechnique> techniques, List<ThreatReport> reports) {
        this.techniques = techniques;
        this.reports = reports;
        this.engine = new MitreExtractionEngine(techniques);

        configureUiDefaults();
        initFrame();
        buildUi();
        populateKnowledgeBaseTable();
        runDatasetBenchmark();

        if (!reports.isEmpty()) {
            reportList.setSelectedIndex(0);
        }
    }

    private void configureUiDefaults() {
        UIManager.put("TabbedPane.background", BG_SURFACE);
        UIManager.put("TabbedPane.foreground", TEXT_PRIMARY);
        UIManager.put("TabbedPane.selected", BG_CARD);
        UIManager.put("TabbedPane.contentAreaColor", BG_DARK);
        UIManager.put("ScrollBar.thumb", BORDER_SUBTLE);
        UIManager.put("ScrollBar.track", BG_DARK);
    }

    private void initFrame() {
        setTitle("Automatic MITRE ATT&CK Extraction | CS213 Advanced Java | SRM University-AP");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(1360, 860);
        setMinimumSize(new Dimension(1100, 720));
        setLocationRelativeTo(null);
        getContentPane().setBackground(BG_DARK);
        setLayout(new BorderLayout(0, 0));
    }

    private void buildUi() {
        add(createHeaderPanel(), BorderLayout.NORTH);

        JPanel leftSidebar = createLeftSidebar();
        JPanel centerWorkspace = createCenterWorkspace();

        JSplitPane mainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftSidebar, centerWorkspace);
        mainSplit.setDividerLocation(310);
        mainSplit.setDividerSize(6);
        mainSplit.setBorder(null);
        mainSplit.setBackground(BG_DARK);
        add(mainSplit, BorderLayout.CENTER);

        add(createFooterBar(), BorderLayout.SOUTH);
    }

    private JPanel createHeaderPanel() {
        JPanel header = new JPanel(new BorderLayout(16, 8));
        header.setBackground(BG_SURFACE);
        header.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER_SUBTLE),
                new EmptyBorder(14, 20, 14, 20)));

        JPanel titleBox = new JPanel(new GridLayout(2, 1, 0, 2));
        titleBox.setOpaque(false);

        JLabel title = new JLabel("Automatic MITRE ATT&CK Technique Extraction");
        title.setFont(new Font("Segoe UI", Font.BOLD, 21));
        title.setForeground(TEXT_PRIMARY);

        JLabel subtitle = new JLabel(
                "SRM UNIVERSITY-AP  |  CS213 ADVANCED JAVA PROGRAMMING  |  CTI Threat Report TTP Analyzer");
        subtitle.setFont(new Font("Segoe UI", Font.BOLD, 11));
        subtitle.setForeground(ACCENT_AMBER);

        titleBox.add(title);
        titleBox.add(subtitle);
        header.add(titleBox, BorderLayout.WEST);

        JPanel statsBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        statsBar.setOpaque(false);

        statKbLabel = createStatCard("MITRE KB", techniques.size() + " TTPs", ACCENT_BLUE);
        statReportsLabel = createStatCard("DATASET", reports.size() + " Reports", TEXT_PRIMARY);
        statExtractedLabel = createStatCard("EXTRACTED", "0 TTPs", ACCENT_EMERALD);
        statIocLabel = createStatCard("IOCs", "0 Found", ACCENT_AMBER);
        statF1Label = createStatCard("REPORT F1", "N/A", ACCENT_EMERALD);

        statsBar.add(statKbLabel);
        statsBar.add(statReportsLabel);
        statsBar.add(statExtractedLabel);
        statsBar.add(statIocLabel);
        statsBar.add(statF1Label);

        header.add(statsBar, BorderLayout.EAST);
        return header;
    }

    private JLabel createStatCard(String caption, String value, Color accent) {
        JLabel label = new JLabel(
                "<html><div style='text-align:center;'>"
                        + "<span style='font-size:9px;color:#9caaa5;'>" + caption + "</span><br>"
                        + "<span style='font-size:13px;font-weight:bold;color:" + toHex(accent) + ";'>"
                        + value + "</span></div></html>",
                SwingConstants.CENTER);
        label.setOpaque(true);
        label.setBackground(BG_CARD);
        label.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_SUBTLE, 1),
                new EmptyBorder(6, 12, 6, 12)));
        return label;
    }

    private void updateStatCard(JLabel label, String caption, String value, Color accent) {
        label.setText(
                "<html><div style='text-align:center;'>"
                        + "<span style='font-size:9px;color:#9caaa5;'>" + caption + "</span><br>"
                        + "<span style='font-size:13px;font-weight:bold;color:" + toHex(accent) + ";'>"
                        + value + "</span></div></html>");
    }

    private JPanel createLeftSidebar() {
        JPanel sidebar = new JPanel(new BorderLayout(0, 10));
        sidebar.setBackground(BG_SURFACE);
        sidebar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 0, 1, BORDER_SUBTLE),
                new EmptyBorder(14, 14, 14, 14)));

        JLabel listTitle = new JLabel("THREAT REPORT DATASET");
        listTitle.setFont(new Font("Segoe UI", Font.BOLD, 12));
        listTitle.setForeground(ACCENT_AMBER);
        sidebar.add(listTitle, BorderLayout.NORTH);

        reportListModel = new DefaultListModel<>();
        for (ThreatReport r : reports) {
            reportListModel.addElement(r);
        }

        reportList = new JList<>(reportListModel);
        reportList.setBackground(BG_DARK);
        reportList.setForeground(TEXT_PRIMARY);
        reportList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        reportList.setCellRenderer(new ThreatReportRenderer());
        reportList.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                ThreatReport selected = reportList.getSelectedValue();
                if (selected != null) {
                    loadReportIntoEditor(selected);
                }
            }
        });

        JScrollPane listScroll = new JScrollPane(reportList);
        listScroll.setBorder(BorderFactory.createLineBorder(BORDER_SUBTLE));
        sidebar.add(listScroll, BorderLayout.CENTER);

        JPanel btnPanel = new JPanel(new GridLayout(4, 1, 0, 8));
        btnPanel.setOpaque(false);

        JButton analyzeBtn = createActionButton("Analyze Current Text", ACCENT_EMERALD, Color.BLACK);
        analyzeBtn.addActionListener(e -> analyzeCurrentText());

        JButton importBtn = createActionButton("Import Threat Report (.txt)", ACCENT_BLUE, Color.BLACK);
        importBtn.addActionListener(e -> importTextReport());

        JButton customBtn = createActionButton("New Custom Threat Text", BG_CARD, TEXT_PRIMARY);
        customBtn.addActionListener(e -> switchToCustomInput());

        JButton benchBtn = createActionButton("Re-run Dataset Benchmark", ACCENT_AMBER, Color.BLACK);
        benchBtn.addActionListener(e -> runDatasetBenchmark());

        btnPanel.add(analyzeBtn);
        btnPanel.add(importBtn);
        btnPanel.add(customBtn);
        btnPanel.add(benchBtn);
        sidebar.add(btnPanel, BorderLayout.SOUTH);

        return sidebar;
    }

    private JPanel createCenterWorkspace() {
        JPanel workspace = new JPanel(new BorderLayout(0, 0));
        workspace.setBackground(BG_DARK);

        // Top: Threat Report Editor & Highlighting Viewer
        JPanel editorPanel = new JPanel(new BorderLayout(0, 8));
        editorPanel.setBackground(BG_DARK);
        editorPanel.setBorder(new EmptyBorder(12, 16, 10, 16));

        JPanel metaBar = new JPanel(new BorderLayout(10, 0));
        metaBar.setOpaque(false);

        reportMetaLabel = new JLabel("Select a dataset report or paste threat intelligence text below");
        reportMetaLabel.setFont(new Font("Segoe UI", Font.BOLD, 13));
        reportMetaLabel.setForeground(TEXT_PRIMARY);
        metaBar.add(reportMetaLabel, BorderLayout.WEST);

        JLabel legendLabel = new JLabel(
                "<html><span style='color:#e09f30;'>&#9632; Explicit ID (Txxxx)</span> &nbsp;&nbsp; "
                        + "<span style='color:#34d399;'>&#9632; ATT&amp;CK Indicator</span> &nbsp;&nbsp; "
                        + "<span style='color:#60a5fa;'>&#9632; IOC (CVE/IP/Reg/Hash)</span></html>");
        legendLabel.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        metaBar.add(legendLabel, BorderLayout.EAST);

        editorPanel.add(metaBar, BorderLayout.NORTH);

        reportTextPane = new JTextPane();
        reportTextPane.setBackground(new Color(12, 15, 17));
        reportTextPane.setForeground(TEXT_PRIMARY);
        reportTextPane.setCaretColor(ACCENT_AMBER);
        reportTextPane.setFont(new Font("Consolas", Font.PLAIN, 13));
        reportTextPane.setBorder(new EmptyBorder(10, 12, 10, 12));

        JScrollPane editorScroll = new JScrollPane(reportTextPane);
        editorScroll.setBorder(BorderFactory.createLineBorder(BORDER_SUBTLE));
        editorPanel.add(editorScroll, BorderLayout.CENTER);

        // Bottom: Results Tabs
        JTabbedPane tabs = new JTabbedPane();
        tabs.setFont(new Font("Segoe UI", Font.BOLD, 12));
        tabs.setBackground(BG_SURFACE);
        tabs.setForeground(TEXT_PRIMARY);

        tabs.addTab("Extracted Techniques", createExtractedTechniquesTab());
        tabs.addTab("Kill-Chain Matrix", createKillChainTab());
        tabs.addTab("Extracted IOCs", createIocTab());
        tabs.addTab("Benchmark & Knowledge Base", createBenchmarkAndKbTab());

        JSplitPane verticalSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, editorPanel, tabs);
        verticalSplit.setDividerLocation(255);
        verticalSplit.setDividerSize(6);
        verticalSplit.setBorder(null);
        verticalSplit.setBackground(BG_DARK);

        workspace.add(verticalSplit, BorderLayout.CENTER);
        return workspace;
    }

    private JPanel createExtractedTechniquesTab() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBackground(BG_DARK);
        panel.setBorder(new EmptyBorder(10, 14, 10, 14));

        // Filter bar
        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        filterBar.setOpaque(false);

        JLabel searchLbl = new JLabel("Filter:");
        searchLbl.setForeground(TEXT_SECONDARY);
        searchField = new JTextField(20);
        styleTextField(searchField);
        searchField.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { applyTableFilter(); }
            public void removeUpdate(DocumentEvent e) { applyTableFilter(); }
            public void changedUpdate(DocumentEvent e) { applyTableFilter(); }
        });

        JLabel tacticLbl = new JLabel("Tactic:");
        tacticLbl.setForeground(TEXT_SECONDARY);
        tacticFilterCombo = new JComboBox<>();
        tacticFilterCombo.addItem("All Tactics");
        for (String t : MitreExtractionEngine.TACTIC_ORDER) {
            tacticFilterCombo.addItem(t);
        }
        tacticFilterCombo.setBackground(BG_CARD);
        tacticFilterCombo.setForeground(TEXT_PRIMARY);
        tacticFilterCombo.addActionListener(e -> applyTableFilter());

        filterBar.add(searchLbl);
        filterBar.add(searchField);
        filterBar.add(tacticLbl);
        filterBar.add(tacticFilterCombo);
        panel.add(filterBar, BorderLayout.NORTH);

        String[] cols = {"Technique ID", "Tactic", "Technique Name", "Severity", "Confidence", "Explicit ID", "Matched Indicators"};
        matchesTableModel = new DefaultTableModel(cols, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        matchesTable = new JTable(matchesTableModel);
        styleTable(matchesTable);
        matchesSorter = new TableRowSorter<>(matchesTableModel);
        matchesTable.setRowSorter(matchesSorter);

        matchesTable.getColumnModel().getColumn(0).setPreferredWidth(95);
        matchesTable.getColumnModel().getColumn(1).setPreferredWidth(135);
        matchesTable.getColumnModel().getColumn(2).setPreferredWidth(210);
        matchesTable.getColumnModel().getColumn(3).setPreferredWidth(85);
        matchesTable.getColumnModel().getColumn(4).setPreferredWidth(95);
        matchesTable.getColumnModel().getColumn(5).setPreferredWidth(80);
        matchesTable.getColumnModel().getColumn(6).setPreferredWidth(260);

        matchesTable.getColumnModel().getColumn(3).setCellRenderer(new SeverityRenderer());
        matchesTable.getColumnModel().getColumn(4).setCellRenderer(new ConfidenceRenderer());

        matchesTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showSelectedTechniqueDetails();
            }
        });

        JScrollPane tableScroll = new JScrollPane(matchesTable);
        tableScroll.setBorder(BorderFactory.createLineBorder(BORDER_SUBTLE));

        // Evidence & Mitigation detail pane
        evidenceDetailArea = new JTextArea();
        evidenceDetailArea.setEditable(false);
        evidenceDetailArea.setLineWrap(true);
        evidenceDetailArea.setWrapStyleWord(true);
        evidenceDetailArea.setBackground(BG_SURFACE);
        evidenceDetailArea.setForeground(TEXT_PRIMARY);
        evidenceDetailArea.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        evidenceDetailArea.setBorder(new EmptyBorder(10, 12, 10, 12));
        evidenceDetailArea.setText("Select an extracted technique row above to inspect evidence sentences and MITRE mitigation guidance.");

        JScrollPane detailScroll = new JScrollPane(evidenceDetailArea);
        detailScroll.setBorder(BorderFactory.createTitledBorder(
                BorderFactory.createLineBorder(BORDER_SUBTLE),
                "Technique Evidence & Recommended Mitigation",
                0, 0, new Font("Segoe UI", Font.BOLD, 11), ACCENT_AMBER));
        detailScroll.setPreferredSize(new Dimension(400, 145));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailScroll);
        split.setDividerLocation(240);
        split.setDividerSize(5);
        split.setBorder(null);
        split.setBackground(BG_DARK);

        panel.add(split, BorderLayout.CENTER);
        return panel;
    }

    private JPanel createKillChainTab() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBackground(BG_DARK);
        heatmapPanel = new TacticHeatmapPanel();
        JScrollPane scroll = new JScrollPane(heatmapPanel);
        scroll.setBorder(null);
        panel.add(scroll, BorderLayout.CENTER);
        return panel;
    }

    private JPanel createIocTab() {
        JPanel panel = new JPanel(new BorderLayout(8, 8));
        panel.setBackground(BG_DARK);
        panel.setBorder(new EmptyBorder(10, 14, 10, 14));

        JLabel info = new JLabel("Automatically extracted Indicators of Compromise (CVEs, IPv4s, Registry Keys, File Hashes):");
        info.setForeground(TEXT_SECONDARY);
        info.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        panel.add(info, BorderLayout.NORTH);

        iocTableModel = new DefaultTableModel(new String[]{"Indicator Type", "Extracted Value"}, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        JTable iocTable = new JTable(iocTableModel);
        styleTable(iocTable);
        iocTable.getColumnModel().getColumn(0).setPreferredWidth(220);
        iocTable.getColumnModel().getColumn(1).setPreferredWidth(540);

        JScrollPane scroll = new JScrollPane(iocTable);
        scroll.setBorder(BorderFactory.createLineBorder(BORDER_SUBTLE));
        panel.add(scroll, BorderLayout.CENTER);
        return panel;
    }

    private JPanel createBenchmarkAndKbTab() {
        JPanel panel = new JPanel(new GridLayout(1, 2, 12, 0));
        panel.setBackground(BG_DARK);
        panel.setBorder(new EmptyBorder(10, 14, 10, 14));

        // Left: Dataset Benchmark Results
        JPanel benchPanel = new JPanel(new BorderLayout(0, 8));
        benchPanel.setBackground(BG_DARK);

        benchmarkSummaryLabel = new JLabel("Dataset Benchmark Evaluation");
        benchmarkSummaryLabel.setFont(new Font("Segoe UI", Font.BOLD, 12));
        benchmarkSummaryLabel.setForeground(ACCENT_EMERALD);
        benchPanel.add(benchmarkSummaryLabel, BorderLayout.NORTH);

        benchmarkTableModel = new DefaultTableModel(
                new String[]{"Report ID", "Threat Actor", "TP", "FP", "FN", "Precision", "Recall", "F1"}, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        JTable benchTable = new JTable(benchmarkTableModel);
        styleTable(benchTable);
        JScrollPane benchScroll = new JScrollPane(benchTable);
        benchScroll.setBorder(BorderFactory.createLineBorder(BORDER_SUBTLE));
        benchPanel.add(benchScroll, BorderLayout.CENTER);

        // Right: MITRE ATT&CK Knowledge Base Explorer
        JPanel kbPanel = new JPanel(new BorderLayout(0, 8));
        kbPanel.setBackground(BG_DARK);

        JLabel kbTitle = new JLabel("Loaded MITRE ATT&CK Knowledge Base (" + techniques.size() + " Techniques)");
        kbTitle.setFont(new Font("Segoe UI", Font.BOLD, 12));
        kbTitle.setForeground(ACCENT_AMBER);
        kbPanel.add(kbTitle, BorderLayout.NORTH);

        kbTableModel = new DefaultTableModel(
                new String[]{"ID", "Tactic", "Technique Name", "Severity", "Keywords"}, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        JTable kbTable = new JTable(kbTableModel);
        styleTable(kbTable);
        JScrollPane kbScroll = new JScrollPane(kbTable);
        kbScroll.setBorder(BorderFactory.createLineBorder(BORDER_SUBTLE));
        kbPanel.add(kbScroll, BorderLayout.CENTER);

        panel.add(benchPanel);
        panel.add(kbPanel);
        return panel;
    }

    private JPanel createFooterBar() {
        JPanel footer = new JPanel(new BorderLayout(12, 0));
        footer.setBackground(BG_SURFACE);
        footer.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, BORDER_SUBTLE),
                new EmptyBorder(8, 18, 8, 18)));

        statusLabel = new JLabel("Ready. Loaded " + techniques.size() + " MITRE ATT&CK techniques and "
                + reports.size() + " CTI reports.");
        statusLabel.setForeground(TEXT_SECONDARY);
        statusLabel.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        footer.add(statusLabel, BorderLayout.WEST);

        JPanel exportButtons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        exportButtons.setOpaque(false);

        JButton exportCsvBtn = createActionButton("Export Results CSV", BG_CARD, TEXT_PRIMARY);
        exportCsvBtn.addActionListener(e -> exportCsv());

        JButton exportNavBtn = createActionButton("Export ATT&CK Navigator JSON", ACCENT_AMBER, Color.BLACK);
        exportNavBtn.addActionListener(e -> exportNavigatorJson());

        exportButtons.add(exportCsvBtn);
        exportButtons.add(exportNavBtn);
        footer.add(exportButtons, BorderLayout.EAST);

        return footer;
    }

    private void loadReportIntoEditor(ThreatReport report) {
        this.currentReport = report;
        String expectedCount = report.getExpectedTechniqueIds().isEmpty()
                ? "Unlabeled"
                : report.getExpectedTechniqueIds().size() + " ground-truth TTPs";
        reportMetaLabel.setText(report.getReportId() + " — " + report.getTitle()
                + "  [" + report.getThreatActor() + " | " + report.getDate() + " | " + expectedCount + "]");
        reportTextPane.setText(report.getBody());
        reportTextPane.setCaretPosition(0);
        analyzeCurrentText();
    }

    private void switchToCustomInput() {
        reportList.clearSelection();
        currentReport = new ThreatReport(
                "CUSTOM",
                "Custom Threat Intelligence Input",
                "Unknown / Analyst Input",
                "2026",
                "Interactive Editor",
                "",
                Collections.emptySet());
        reportMetaLabel.setText("Custom Input Mode — Paste or type a threat report below, then click 'Analyze Current Text'");
        reportTextPane.setText(
                "Paste any cyber threat report, SOC incident log, or malware advisory here.\n"
                        + "Example: The adversary sent a spearphishing email with a weaponized docx attachment, "
                        + "invoked PowerShell -EncodedCommand, dumped LSASS memory via mimikatz, and deleted shadow copies with vssadmin.");
        analyzeCurrentText();
    }

    private void importTextReport() {
        JFileChooser chooser = new JFileChooser(".");
        chooser.setFileFilter(new FileNameExtensionFilter("Text / Markdown Threat Reports (*.txt, *.md)", "txt", "md"));
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            Path filePath = chooser.getSelectedFile().toPath();
            try {
                String content = Files.readString(filePath, StandardCharsets.UTF_8);
                ThreatReport imported = new ThreatReport(
                        "IMPORTED",
                        filePath.getFileName().toString(),
                        "External File",
                        "Local Import",
                        filePath.toString(),
                        content,
                        Collections.emptySet());
                reportListModel.addElement(imported);
                reportList.setSelectedValue(imported, true);
                statusLabel.setText("Imported report from " + filePath.getFileName());
            } catch (IOException ex) {
                JOptionPane.showMessageDialog(this, "Could not read file: " + ex.getMessage(),
                        "Import Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private void analyzeCurrentText() {
        String text = reportTextPane.getText();
        Set<String> expected = (currentReport != null) ? currentReport.getExpectedTechniqueIds() : Collections.emptySet();
        currentResult = engine.analyze(text, expected);

        applySyntaxHighlights(text, currentResult.getHighlightSpans());
        populateMatchesTable(currentResult.getMatches());
        populateIocTable(currentResult.getIocs());
        heatmapPanel.setAnalysisResult(currentResult);

        updateStatCard(statExtractedLabel, "EXTRACTED", currentResult.getMatches().size() + " TTPs", ACCENT_EMERALD);
        updateStatCard(statIocLabel, "IOCs", currentResult.getIocs().size() + " Found", ACCENT_AMBER);

        MitreExtractionEngine.EvaluationMetrics eval = currentResult.getEvaluation();
        if (eval != null) {
            String f1Pct = String.format(Locale.ROOT, "%.1f%%", eval.getF1Score() * 100.0);
            updateStatCard(statF1Label, "REPORT F1", f1Pct, ACCENT_EMERALD);
            statusLabel.setText(String.format(Locale.ROOT,
                    "Extracted %d techniques & %d IOCs | Precision: %.1f%%, Recall: %.1f%%, F1: %.1f%% (TP=%d, FP=%d, FN=%d)",
                    currentResult.getMatches().size(),
                    currentResult.getIocs().size(),
                    eval.getPrecision() * 100.0,
                    eval.getRecall() * 100.0,
                    eval.getF1Score() * 100.0,
                    eval.getTruePositives(),
                    eval.getFalsePositives(),
                    eval.getFalseNegatives()));
        } else {
            updateStatCard(statF1Label, "REPORT F1", "Custom", TEXT_SECONDARY);
            statusLabel.setText("Extracted " + currentResult.getMatches().size()
                    + " MITRE ATT&CK techniques and " + currentResult.getIocs().size() + " IOCs.");
        }

        if (matchesTableModel.getRowCount() > 0) {
            matchesTable.setRowSelectionInterval(0, 0);
        } else {
            evidenceDetailArea.setText("No MITRE ATT&CK techniques matched the current text.");
        }
    }

    private void applySyntaxHighlights(String text, List<MitreExtractionEngine.HighlightSpan> spans) {
        StyledDocument doc = reportTextPane.getStyledDocument();
        SimpleAttributeSet base = new SimpleAttributeSet();
        StyleConstants.setForeground(base, TEXT_PRIMARY);
        StyleConstants.setBackground(base, new Color(12, 15, 17));
        StyleConstants.setBold(base, false);
        doc.setCharacterAttributes(0, text.length(), base, true);

        // Apply spans in priority order: IOC -> KEYWORD -> EXPLICIT_ID
        applySpanKind(doc, text.length(), spans, MitreExtractionEngine.HighlightSpan.Kind.IOC,
                ACCENT_BLUE, new Color(25, 48, 78));
        applySpanKind(doc, text.length(), spans, MitreExtractionEngine.HighlightSpan.Kind.TECHNIQUE_KEYWORD,
                ACCENT_EMERALD, new Color(18, 56, 46));
        applySpanKind(doc, text.length(), spans, MitreExtractionEngine.HighlightSpan.Kind.EXPLICIT_ID,
                ACCENT_AMBER, new Color(68, 48, 16));
    }

    private void applySpanKind(
            StyledDocument doc,
            int maxLen,
            List<MitreExtractionEngine.HighlightSpan> spans,
            MitreExtractionEngine.HighlightSpan.Kind targetKind,
            Color fg,
            Color bg) {
        SimpleAttributeSet attrs = new SimpleAttributeSet();
        StyleConstants.setForeground(attrs, fg);
        StyleConstants.setBackground(attrs, bg);
        StyleConstants.setBold(attrs, true);

        for (MitreExtractionEngine.HighlightSpan s : spans) {
            if (s.getKind() == targetKind && s.getStart() >= 0 && s.getEnd() <= maxLen) {
                doc.setCharacterAttributes(s.getStart(), s.getEnd() - s.getStart(), attrs, true);
            }
        }
    }

    private void populateMatchesTable(List<ExtractedMatch> matches) {
        matchesTableModel.setRowCount(0);
        for (ExtractedMatch m : matches) {
            AttackTechnique t = m.getTechnique();
            matchesTableModel.addRow(new Object[]{
                    t.getId(),
                    t.getTactic(),
                    t.getName(),
                    t.getSeverity().name(),
                    m.getConfidencePercent() + "%",
                    m.isExplicitIdDetected() ? "Yes" : "No",
                    String.join(", ", m.getMatchedKeywords())
            });
        }
    }

    private void populateIocTable(List<MitreExtractionEngine.ExtractedIoc> iocs) {
        iocTableModel.setRowCount(0);
        for (MitreExtractionEngine.ExtractedIoc ioc : iocs) {
            iocTableModel.addRow(new Object[]{ioc.getType(), ioc.getValue()});
        }
    }

    private void showSelectedTechniqueDetails() {
        int viewRow = matchesTable.getSelectedRow();
        if (viewRow < 0 || currentResult == null) return;
        int modelRow = matchesTable.convertRowIndexToModel(viewRow);
        if (modelRow < 0 || modelRow >= currentResult.getMatches().size()) return;

        ExtractedMatch m = currentResult.getMatches().get(modelRow);
        AttackTechnique t = m.getTechnique();

        StringBuilder sb = new StringBuilder();
        sb.append(t.getId()).append(" — ").append(t.getName())
                .append("  [").append(t.getTactic()).append(" | Severity: ").append(t.getSeverity())
                .append(" | Confidence: ").append(m.getConfidencePercent()).append("%]\n");
        sb.append("Description: ").append(t.getDescription()).append("\n");
        sb.append("Mitigation:  ").append(t.getMitigation()).append("\n");
        sb.append("Evidence Sentences:\n");
        if (m.getEvidenceSentences().isEmpty()) {
            sb.append("  • Matched by explicit technique ID reference.\n");
        } else {
            for (String sentence : m.getEvidenceSentences()) {
                sb.append("  • ").append(sentence).append("\n");
            }
        }
        evidenceDetailArea.setText(sb.toString());
        evidenceDetailArea.setCaretPosition(0);
    }

    private void applyTableFilter() {
        if (matchesSorter == null) return;
        String query = searchField.getText().trim().toLowerCase(Locale.ROOT);
        String selectedTactic = (String) tacticFilterCombo.getSelectedItem();

        matchesSorter.setRowFilter(new RowFilter<DefaultTableModel, Integer>() {
            @Override
            public boolean include(Entry<? extends DefaultTableModel, ? extends Integer> entry) {
                String tactic = entry.getStringValue(1);
                if (selectedTactic != null && !"All Tactics".equals(selectedTactic)
                        && !selectedTactic.equalsIgnoreCase(tactic)) {
                    return false;
                }
                if (query.isEmpty()) return true;
                for (int i = 0; i < entry.getValueCount(); i++) {
                    if (entry.getStringValue(i).toLowerCase(Locale.ROOT).contains(query)) {
                        return true;
                    }
                }
                return false;
            }
        });
    }

    private void populateKnowledgeBaseTable() {
        kbTableModel.setRowCount(0);
        for (AttackTechnique t : techniques) {
            kbTableModel.addRow(new Object[]{
                    t.getId(),
                    t.getTactic(),
                    t.getName(),
                    t.getSeverity().name(),
                    String.join(", ", t.getKeywords())
            });
        }
    }

    private void runDatasetBenchmark() {
        benchmarkTableModel.setRowCount(0);
        int totalTp = 0, totalFp = 0, totalFn = 0;
        int labeledCount = 0;

        for (ThreatReport r : reports) {
            if (r.getExpectedTechniqueIds().isEmpty()) continue;
            labeledCount++;
            MitreExtractionEngine.AnalysisResult res = engine.analyze(r.getBody(), r.getExpectedTechniqueIds());
            MitreExtractionEngine.EvaluationMetrics m = res.getEvaluation();
            totalTp += m.getTruePositives();
            totalFp += m.getFalsePositives();
            totalFn += m.getFalseNegatives();

            benchmarkTableModel.addRow(new Object[]{
                    r.getReportId(),
                    r.getThreatActor(),
                    m.getTruePositives(),
                    m.getFalsePositives(),
                    m.getFalseNegatives(),
                    String.format(Locale.ROOT, "%.1f%%", m.getPrecision() * 100.0),
                    String.format(Locale.ROOT, "%.1f%%", m.getRecall() * 100.0),
                    String.format(Locale.ROOT, "%.1f%%", m.getF1Score() * 100.0)
            });
        }

        MitreExtractionEngine.EvaluationMetrics micro =
                new MitreExtractionEngine.EvaluationMetrics(totalTp, totalFp, totalFn);
        benchmarkSummaryLabel.setText(String.format(Locale.ROOT,
                "Benchmark across %d labeled CTI reports  |  Micro Precision: %.1f%%  |  Recall: %.1f%%  |  F1: %.1f%%",
                labeledCount,
                micro.getPrecision() * 100.0,
                micro.getRecall() * 100.0,
                micro.getF1Score() * 100.0));
    }

    private void exportCsv() {
        if (currentResult == null || currentResult.getMatches().isEmpty()) {
            JOptionPane.showMessageDialog(this, "No extracted techniques to export.", "Export", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser(".");
        chooser.setSelectedFile(new java.io.File("extracted_mitre_techniques.csv"));
        if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            Path out = chooser.getSelectedFile().toPath();
            try {
                String title = currentReport != null ? currentReport.getTitle() : "Custom Threat Report";
                MitreDatasetLoader.exportMatchesToCsv(out, title, currentResult.getMatches());
                statusLabel.setText("Exported CSV to " + out.toAbsolutePath());
            } catch (IOException ex) {
                JOptionPane.showMessageDialog(this, "CSV export failed: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private void exportNavigatorJson() {
        if (currentResult == null || currentResult.getMatches().isEmpty()) {
            JOptionPane.showMessageDialog(this, "No extracted techniques to export.", "Export", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser(".");
        chooser.setSelectedFile(new java.io.File("mitre_navigator_layer.json"));
        if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            Path out = chooser.getSelectedFile().toPath();
            try {
                String title = currentReport != null ? currentReport.getTitle() : "Custom Threat Report";
                MitreDatasetLoader.exportNavigatorJson(out, title, currentResult.getMatches());
                statusLabel.setText("Exported MITRE ATT&CK Navigator JSON to " + out.toAbsolutePath());
            } catch (IOException ex) {
                JOptionPane.showMessageDialog(this, "JSON export failed: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private JButton createActionButton(String text, Color bg, Color fg) {
        JButton btn = new JButton(text);
        btn.setBackground(bg);
        btn.setForeground(fg);
        btn.setFocusPainted(false);
        btn.setFont(new Font("Segoe UI", Font.BOLD, 12));
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_SUBTLE, 1),
                new EmptyBorder(8, 12, 8, 12)));
        return btn;
    }

    private void styleTextField(JTextField tf) {
        tf.setBackground(BG_CARD);
        tf.setForeground(TEXT_PRIMARY);
        tf.setCaretColor(ACCENT_AMBER);
        tf.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_SUBTLE),
                new EmptyBorder(4, 8, 4, 8)));
    }

    private void styleTable(JTable table) {
        table.setBackground(BG_DARK);
        table.setForeground(TEXT_PRIMARY);
        table.setGridColor(new Color(34, 42, 42));
        table.setRowHeight(26);
        table.setSelectionBackground(new Color(44, 66, 58));
        table.setSelectionForeground(TEXT_PRIMARY);
        table.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        table.getTableHeader().setBackground(BG_CARD);
        table.getTableHeader().setForeground(ACCENT_AMBER);
        table.getTableHeader().setFont(new Font("Segoe UI", Font.BOLD, 12));
    }

    private static String toHex(Color c) {
        return String.format("#%02x%02x%02x", c.getRed(), c.getGreen(), c.getBlue());
    }

    /** Custom cell renderer for the left dataset report list. */
    private class ThreatReportRenderer extends JPanel implements ListCellRenderer<ThreatReport> {
        private final JLabel titleLbl = new JLabel();
        private final JLabel metaLbl = new JLabel();

        ThreatReportRenderer() {
            setLayout(new BorderLayout(0, 3));
            setBorder(new EmptyBorder(8, 10, 8, 10));
            titleLbl.setFont(new Font("Segoe UI", Font.BOLD, 12));
            metaLbl.setFont(new Font("Segoe UI", Font.PLAIN, 11));
            add(titleLbl, BorderLayout.NORTH);
            add(metaLbl, BorderLayout.SOUTH);
        }

        @Override
        public Component getListCellRendererComponent(
                JList<? extends ThreatReport> list,
                ThreatReport value,
                int index,
                boolean isSelected,
                boolean cellHasFocus) {
            titleLbl.setText(value.getReportId() + " • " + value.getThreatActor());
            metaLbl.setText(value.getTitle());
            setBackground(isSelected ? new Color(39, 54, 48) : BG_DARK);
            titleLbl.setForeground(isSelected ? ACCENT_AMBER : TEXT_PRIMARY);
            metaLbl.setForeground(TEXT_SECONDARY);
            setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(0, isSelected ? 3 : 0, 1, 0,
                            isSelected ? ACCENT_AMBER : new Color(30, 36, 36)),
                    new EmptyBorder(7, 9, 7, 9)));
            return this;
        }
    }

    /** Color-coded severity cell renderer. */
    private class SeverityRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(
                JTable table, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
            JLabel lbl = (JLabel) super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            lbl.setHorizontalAlignment(SwingConstants.CENTER);
            lbl.setFont(new Font("Segoe UI", Font.BOLD, 11));
            String sev = String.valueOf(value);
            switch (sev) {
                case "CRITICAL": lbl.setForeground(ACCENT_RED); break;
                case "HIGH":     lbl.setForeground(ACCENT_AMBER); break;
                case "MEDIUM":   lbl.setForeground(ACCENT_BLUE); break;
                default:         lbl.setForeground(ACCENT_EMERALD); break;
            }
            return lbl;
        }
    }

    /** Confidence percentage cell renderer with visual emphasis. */
    private class ConfidenceRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(
                JTable table, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
            JLabel lbl = (JLabel) super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            lbl.setHorizontalAlignment(SwingConstants.CENTER);
            lbl.setFont(new Font("Consolas", Font.BOLD, 12));
            String raw = String.valueOf(value).replace("%", "").trim();
            int pct = 0;
            try { pct = Integer.parseInt(raw); } catch (NumberFormatException ignored) {}
            lbl.setForeground(pct >= 80 ? ACCENT_EMERALD : (pct >= 60 ? ACCENT_AMBER : ACCENT_BLUE));
            return lbl;
        }
    }
}
