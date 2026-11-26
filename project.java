import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Locale;

/**
 * Main entry point for the CS213 Advanced Java Programming Project:
 * "Automatic MITRE ATT&CK Technique Extraction from Threat Reports"
 * SRM University-AP, Amaravati (2026).
 *
 * Usage:
 *   javac *.java
 *   java project               -> Launches the interactive Swing GUI
 *   java project --benchmark   -> Prints dataset evaluation metrics to the console
 */
public class project {

    private static final Path TECHNIQUES_CSV = Paths.get("data", "mitre_attack_techniques.csv");
    private static final Path REPORTS_CSV = Paths.get("data", "sample_threat_reports.csv");

    public static void main(String[] args) {
        if (!Files.exists(TECHNIQUES_CSV) || !Files.exists(REPORTS_CSV)) {
            String msg = "Dataset files not found in ./data/\n"
                    + "Expected:\n  - " + TECHNIQUES_CSV.toAbsolutePath()
                    + "\n  - " + REPORTS_CSV.toAbsolutePath();
            System.err.println(msg);
            if (args.length == 0) {
                JOptionPane.showMessageDialog(null, msg, "Missing Dataset", JOptionPane.ERROR_MESSAGE);
            }
            return;
        }

        try {
            List<AttackTechnique> techniques = MitreDatasetLoader.loadTechniques(TECHNIQUES_CSV);
            List<ThreatReport> reports = MitreDatasetLoader.loadThreatReports(REPORTS_CSV);

            if (args.length > 0 && "--benchmark".equalsIgnoreCase(args[0])) {
                runCliBenchmark(techniques, reports);
                return;
            }

            SwingUtilities.invokeLater(() -> {
                MitreExtractorFrame frame = new MitreExtractorFrame(techniques, reports);
                frame.setVisible(true);
            });
        } catch (IOException ex) {
            System.err.println("Failed to load datasets: " + ex.getMessage());
            ex.printStackTrace();
        }
    }

    private static void runCliBenchmark(List<AttackTechnique> techniques, List<ThreatReport> reports) {
        MitreExtractionEngine engine = new MitreExtractionEngine(techniques);
        System.out.println("==========================================================================");
        System.out.println(" Automatic MITRE ATT&CK Technique Extraction - Dataset Benchmark");
        System.out.println(" Loaded Techniques: " + techniques.size() + " | Loaded CTI Reports: " + reports.size());
        System.out.println("==========================================================================");

        int totalTp = 0, totalFp = 0, totalFn = 0;
        for (ThreatReport report : reports) {
            MitreExtractionEngine.AnalysisResult result =
                    engine.analyze(report.getBody(), report.getExpectedTechniqueIds());
            MitreExtractionEngine.EvaluationMetrics eval = result.getEvaluation();
            if (eval != null) {
                totalTp += eval.getTruePositives();
                totalFp += eval.getFalsePositives();
                totalFn += eval.getFalseNegatives();

                System.out.printf(Locale.ROOT,
                        "%-12s | %-30s | Extracted: %2d | TP:%2d FP:%2d FN:%2d | P:%.1f%% R:%.1f%% F1:%.1f%%%n",
                        report.getReportId(),
                        report.getThreatActor(),
                        result.getMatches().size(),
                        eval.getTruePositives(),
                        eval.getFalsePositives(),
                        eval.getFalseNegatives(),
                        eval.getPrecision() * 100.0,
                        eval.getRecall() * 100.0,
                        eval.getF1Score() * 100.0);
            }
        }

        MitreExtractionEngine.EvaluationMetrics micro =
                new MitreExtractionEngine.EvaluationMetrics(totalTp, totalFp, totalFn);
        System.out.println("--------------------------------------------------------------------------");
        System.out.printf(Locale.ROOT,
                "OVERALL MICRO BENCHMARK -> TP: %d, FP: %d, FN: %d | Precision: %.2f%% | Recall: %.2f%% | F1-Score: %.2f%%%n",
                totalTp, totalFp, totalFn,
                micro.getPrecision() * 100.0,
                micro.getRecall() * 100.0,
                micro.getF1Score() * 100.0);
    }
}
