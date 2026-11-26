import javax.swing.JPanel;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.RoundRectangle2D;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Custom Graphics2D panel rendering a MITRE ATT&CK Kill-Chain Tactic Matrix
 * and technique confidence breakdown for the currently analyzed threat report.
 */
public class TacticHeatmapPanel extends JPanel {

    private static final Color BG_PANEL = new Color(18, 22, 26);
    private static final Color CARD_EMPTY = new Color(28, 34, 40);
    private static final Color CARD_BORDER = new Color(52, 62, 74);
    private static final Color TEXT_PRIMARY = new Color(235, 240, 245);
    private static final Color TEXT_MUTED = new Color(145, 160, 175);
    private static final Color ACCENT_AMBER = new Color(230, 159, 36);

    private Map<String, List<ExtractedMatch>> byTactic = new LinkedHashMap<>();

    public TacticHeatmapPanel() {
        setBackground(BG_PANEL);
        setPreferredSize(new Dimension(780, 420));
    }

    public void setAnalysisResult(MitreExtractionEngine.AnalysisResult result) {
        if (result == null) {
            this.byTactic = Collections.emptyMap();
        } else {
            this.byTactic = result.getByTactic();
        }
        repaint();
    }

    @Override
    protected void paintComponent(Graphics g) {
        super.paintComponent(g);
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

        int width = getWidth();
        int height = getHeight();

        // Title bar
        g2.setFont(new Font("Segoe UI", Font.BOLD, 15));
        g2.setColor(TEXT_PRIMARY);
        g2.drawString("MITRE ATT&CK Kill-Chain Coverage Matrix", 18, 28);

        g2.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        g2.setColor(TEXT_MUTED);
        g2.drawString("Columns show Enterprise Tactics; highlighted tiles indicate extracted techniques & confidence.", 18, 47);

        List<String> tactics = MitreExtractionEngine.TACTIC_ORDER;
        int cols = tactics.size();
        int padX = 14;
        int startY = 64;
        int gap = 7;
        int colW = Math.max(62, (width - 2 * padX - (cols - 1) * gap) / cols);

        for (int c = 0; c < cols; c++) {
            String tactic = tactics.get(c);
            int x = padX + c * (colW + gap);
            List<ExtractedMatch> hits = byTactic.getOrDefault(tactic, Collections.emptyList());

            // Tactic header tile
            Color headerBg = hits.isEmpty() ? CARD_EMPTY : new Color(46, 56, 44);
            Color headerBorder = hits.isEmpty() ? CARD_BORDER : ACCENT_AMBER;
            g2.setColor(headerBg);
            g2.fill(new RoundRectangle2D.Double(x, startY, colW, 48, 8, 8));
            g2.setColor(headerBorder);
            g2.setStroke(new BasicStroke(hits.isEmpty() ? 1.0f : 1.6f));
            g2.draw(new RoundRectangle2D.Double(x, startY, colW, 48, 8, 8));

            g2.setFont(new Font("Segoe UI", Font.BOLD, 10));
            g2.setColor(hits.isEmpty() ? TEXT_MUTED : TEXT_PRIMARY);
            drawCenteredWrapped(g2, tactic, x + 4, startY + 15, colW - 8, 12);

            // Hit count badge
            String countText = hits.size() + (hits.size() == 1 ? " hit" : " hits");
            g2.setFont(new Font("Segoe UI", Font.BOLD, 10));
            g2.setColor(hits.isEmpty() ? new Color(100, 110, 122) : ACCENT_AMBER);
            FontMetrics fm = g2.getFontMetrics();
            g2.drawString(countText, x + (colW - fm.stringWidth(countText)) / 2, startY + 42);

            // Technique tiles beneath header
            int tileY = startY + 56;
            int tileH = 48;
            int maxTiles = Math.max(1, (height - tileY - 16) / (tileH + 6));

            if (hits.isEmpty()) {
                g2.setColor(new Color(24, 28, 33));
                g2.fill(new RoundRectangle2D.Double(x, tileY, colW, tileH, 6, 6));
                g2.setColor(new Color(40, 46, 54));
                g2.draw(new RoundRectangle2D.Double(x, tileY, colW, tileH, 6, 6));
                g2.setFont(new Font("Segoe UI", Font.PLAIN, 10));
                g2.setColor(new Color(90, 100, 112));
                String none = "—";
                FontMetrics nfm = g2.getFontMetrics();
                g2.drawString(none, x + (colW - nfm.stringWidth(none)) / 2, tileY + 28);
            } else {
                for (int i = 0; i < Math.min(hits.size(), maxTiles); i++) {
                    ExtractedMatch m = hits.get(i);
                    int y = tileY + i * (tileH + 6);
                    Color sevColor = colorForSeverity(m.getTechnique().getSeverity());

                    g2.setColor(new Color(sevColor.getRed(), sevColor.getGreen(), sevColor.getBlue(), 42));
                    g2.fill(new RoundRectangle2D.Double(x, y, colW, tileH, 6, 6));
                    g2.setColor(sevColor);
                    g2.setStroke(new BasicStroke(1.2f));
                    g2.draw(new RoundRectangle2D.Double(x, y, colW, tileH, 6, 6));

                    g2.setFont(new Font("Consolas", Font.BOLD, 11));
                    g2.setColor(TEXT_PRIMARY);
                    g2.drawString(m.getTechnique().getId(), x + 6, y + 16);

                    g2.setFont(new Font("Segoe UI", Font.PLAIN, 10));
                    g2.setColor(TEXT_MUTED);
                    String shortName = truncate(g2.getFontMetrics(), m.getTechnique().getName(), colW - 10);
                    g2.drawString(shortName, x + 6, y + 30);

                    // Confidence bar at bottom of tile
                    int barW = colW - 12;
                    int fillW = (int) (barW * (m.getConfidencePercent() / 100.0));
                    g2.setColor(new Color(30, 36, 42));
                    g2.fillRect(x + 6, y + 36, barW, 5);
                    g2.setColor(sevColor);
                    g2.fillRect(x + 6, y + 36, fillW, 5);
                }
            }
        }
        g2.dispose();
    }

    private Color colorForSeverity(AttackTechnique.Severity sev) {
        switch (sev) {
            case CRITICAL: return new Color(235, 87, 87);
            case HIGH:     return new Color(242, 153, 74);
            case MEDIUM:   return new Color(86, 174, 247);
            default:       return new Color(111, 207, 151);
        }
    }

    private void drawCenteredWrapped(Graphics2D g2, String text, int x, int y, int maxWidth, int lineHeight) {
        FontMetrics fm = g2.getFontMetrics();
        if (fm.stringWidth(text) <= maxWidth) {
            g2.drawString(text, x + (maxWidth - fm.stringWidth(text)) / 2, y + 6);
            return;
        }
        String[] words = text.split("\\s+");
        StringBuilder line1 = new StringBuilder();
        StringBuilder line2 = new StringBuilder();
        for (String w : words) {
            if (line2.length() == 0 && fm.stringWidth((line1 + " " + w).trim()) <= maxWidth) {
                if (line1.length() > 0) line1.append(" ");
                line1.append(w);
            } else {
                if (line2.length() > 0) line2.append(" ");
                line2.append(w);
            }
        }
        String l1 = line1.toString();
        String l2 = truncate(fm, line2.toString(), maxWidth);
        g2.drawString(l1, x + (maxWidth - fm.stringWidth(l1)) / 2, y);
        g2.drawString(l2, x + (maxWidth - fm.stringWidth(l2)) / 2, y + lineHeight);
    }

    private String truncate(FontMetrics fm, String text, int maxWidth) {
        if (fm.stringWidth(text) <= maxWidth) return text;
        String ellipsis = "...";
        int cut = text.length();
        while (cut > 1 && fm.stringWidth(text.substring(0, cut) + ellipsis) > maxWidth) {
            cut--;
        }
        return text.substring(0, cut) + ellipsis;
    }
}
