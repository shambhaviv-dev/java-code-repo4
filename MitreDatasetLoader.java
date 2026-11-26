import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Loads MITRE ATT&CK techniques and Threat Intelligence report datasets from CSV files,
 * and exports extraction results to CSV or MITRE ATT&CK Navigator JSON format.
 */
public class MitreDatasetLoader {

    /**
     * Loads the MITRE ATT&CK knowledge base from a CSV file.
     */
    public static List<AttackTechnique> loadTechniques(Path csvPath) throws IOException {
        List<AttackTechnique> techniques = new ArrayList<>();
        List<List<String>> rows = parseCsv(csvPath);

        // Skip header row (index 0)
        for (int i = 1; i < rows.size(); i++) {
            List<String> cols = rows.get(i);
            if (cols.size() < 7) continue;

            String id = cols.get(0).trim();
            String tactic = cols.get(1).trim();
            String name = cols.get(2).trim();
            AttackTechnique.Severity severity = AttackTechnique.Severity.fromString(cols.get(3));

            List<String> keywords = new ArrayList<>();
            for (String kw : cols.get(4).split("\\|")) {
                String trimmed = kw.trim();
                if (!trimmed.isEmpty()) {
                    keywords.add(trimmed);
                }
            }

            String mitigation = cols.get(5).trim();
            String description = cols.get(6).trim();
            techniques.add(new AttackTechnique(id, tactic, name, severity, keywords, mitigation, description));
        }
        return techniques;
    }

    /**
     * Loads labeled Cyber Threat Intelligence (CTI) reports from a CSV file.
     */
    public static List<ThreatReport> loadThreatReports(Path csvPath) throws IOException {
        List<ThreatReport> reports = new ArrayList<>();
        List<List<String>> rows = parseCsv(csvPath);

        for (int i = 1; i < rows.size(); i++) {
            List<String> cols = rows.get(i);
            if (cols.size() < 6) continue;

            String reportId = cols.get(0).trim();
            String title = cols.get(1).trim();
            String threatActor = cols.get(2).trim();
            String date = cols.get(3).trim();
            String source = cols.get(4).trim();
            String body = cols.get(5).trim();

            Set<String> expectedIds = new LinkedHashSet<>();
            if (cols.size() >= 7 && !cols.get(6).trim().isEmpty()) {
                Arrays.stream(cols.get(6).split("\\|"))
                        .map(String::trim)
                        .filter(s -> !s.isEmpty())
                        .forEach(expectedIds::add);
            }

            reports.add(new ThreatReport(reportId, title, threatActor, date, source, body, expectedIds));
        }
        return reports;
    }

    /**
     * Exports extracted techniques to a human-readable CSV report.
     */
    public static void exportMatchesToCsv(Path outPath, String reportTitle, List<ExtractedMatch> matches)
            throws IOException {
        try (BufferedWriter writer = Files.newBufferedWriter(outPath, StandardCharsets.UTF_8)) {
            writer.write("report_title,technique_id,tactic,technique_name,severity,confidence_pct,explicit_id,matched_keywords,mitigation");
            writer.newLine();
            for (ExtractedMatch match : matches) {
                AttackTechnique t = match.getTechnique();
                String line = String.join(",",
                        csvQuote(reportTitle),
                        csvQuote(t.getId()),
                        csvQuote(t.getTactic()),
                        csvQuote(t.getName()),
                        csvQuote(t.getSeverity().name()),
                        String.valueOf(match.getConfidencePercent()),
                        String.valueOf(match.isExplicitIdDetected()),
                        csvQuote(String.join("; ", match.getMatchedKeywords())),
                        csvQuote(t.getMitigation())
                );
                writer.write(line);
                writer.newLine();
            }
        }
    }

    /**
     * Exports extracted techniques as a MITRE ATT&CK Navigator v4.5 JSON layer.
     */
    public static void exportNavigatorJson(Path outPath, String layerName, List<ExtractedMatch> matches)
            throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"name\": ").append(jsonQuote(layerName)).append(",\n");
        sb.append("  \"versions\": { \"attack\": \"15\", \"navigator\": \"4.9.5\", \"layer\": \"4.5\" },\n");
        sb.append("  \"domain\": \"enterprise-attack\",\n");
        sb.append("  \"description\": ").append(jsonQuote("Auto-extracted on " + Instant.now())).append(",\n");
        sb.append("  \"techniques\": [\n");

        for (int i = 0; i < matches.size(); i++) {
            ExtractedMatch m = matches.get(i);
            AttackTechnique t = m.getTechnique();
            String color = m.getConfidencePercent() >= 80 ? "#e05252"
                    : (m.getConfidencePercent() >= 55 ? "#e69f24" : "#3b82f6");

            sb.append("    {\n");
            sb.append("      \"techniqueID\": ").append(jsonQuote(t.getId())).append(",\n");
            sb.append("      \"tactic\": ").append(jsonQuote(t.getTactic().toLowerCase().replace(" ", "-"))).append(",\n");
            sb.append("      \"score\": ").append(m.getConfidencePercent()).append(",\n");
            sb.append("      \"color\": ").append(jsonQuote(color)).append(",\n");
            sb.append("      \"comment\": ").append(jsonQuote("Matched: " + String.join(", ", m.getMatchedKeywords()))).append(",\n");
            sb.append("      \"enabled\": true\n");
            sb.append("    }").append(i + 1 < matches.size() ? "," : "").append("\n");
        }

        sb.append("  ]\n");
        sb.append("}\n");

        Files.writeString(outPath, sb.toString(), StandardCharsets.UTF_8);
    }

    /**
     * RFC-4180 compliant CSV parser handling quoted fields, embedded commas, and escaped quotes.
     */
    private static List<List<String>> parseCsv(Path csvPath) throws IOException {
        List<List<String>> records = new ArrayList<>();
        try (BufferedReader reader = Files.newBufferedReader(csvPath, StandardCharsets.UTF_8)) {
            StringBuilder currentRecord = new StringBuilder();
            String line;
            boolean inQuotes = false;

            while ((line = reader.readLine()) != null) {
                if (currentRecord.length() > 0) {
                    currentRecord.append("\n");
                }
                currentRecord.append(line);

                for (int i = 0; i < line.length(); i++) {
                    if (line.charAt(i) == '"') {
                        inQuotes = !inQuotes;
                    }
                }

                if (!inQuotes) {
                    String raw = currentRecord.toString();
                    currentRecord.setLength(0);
                    if (!raw.trim().isEmpty()) {
                        records.add(splitCsvLine(raw));
                    }
                }
            }
            if (currentRecord.length() > 0) {
                records.add(splitCsvLine(currentRecord.toString()));
            }
        }
        return records;
    }

    private static List<String> splitCsvLine(String line) {
        List<String> fields = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean inQuotes = false;

        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (ch == '"') {
                if (inQuotes && i + 1 < line.length() && line.charAt(i + 1) == '"') {
                    field.append('"');
                    i++;
                } else {
                    inQuotes = !inQuotes;
                }
            } else if (ch == ',' && !inQuotes) {
                fields.add(field.toString());
                field.setLength(0);
            } else {
                field.append(ch);
            }
        }
        fields.add(field.toString());
        return fields;
    }

    private static String csvQuote(String value) {
        if (value == null) return "\"\"";
        return "\"" + value.replace("\"", "\"\"") + "\"";
    }

    private static String jsonQuote(String value) {
        if (value == null) return "\"\"";
        return "\"" + value
                .replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "") + "\"";
    }
}
