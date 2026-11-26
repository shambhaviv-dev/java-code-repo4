import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Core NLP/Heuristic extraction engine that analyzes unstructured threat intelligence
 * reports, extracts MITRE ATT&CK techniques with confidence scores, extracts IOCs,
 * produces highlight spans for the GUI, and computes precision/recall/F1 metrics.
 */
public class MitreExtractionEngine {

    /** Canonical order of MITRE ATT&CK Enterprise Tactics across the kill chain. */
    public static final List<String> TACTIC_ORDER = List.of(
            "Initial Access",
            "Execution",
            "Persistence",
            "Defense Evasion",
            "Credential Access",
            "Discovery",
            "Lateral Movement",
            "Collection",
            "Command and Control",
            "Exfiltration",
            "Impact"
    );

    private static final Pattern EXPLICIT_TECHNIQUE_PATTERN =
            Pattern.compile("\\b(T\\d{4}(?:\\.\\d{3})?)\\b", Pattern.CASE_INSENSITIVE);

    private static final Pattern CVE_PATTERN =
            Pattern.compile("\\bCVE-\\d{4}-\\d{4,7}\\b", Pattern.CASE_INSENSITIVE);

    private static final Pattern IPV4_PATTERN =
            Pattern.compile("\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b");

    private static final Pattern REGISTRY_PATTERN =
            Pattern.compile("\\b(?:HKLM|HKCU|HKCR|HKU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\\\[\\w\\\\.-]+", Pattern.CASE_INSENSITIVE);

    private static final Pattern HASH_PATTERN =
            Pattern.compile("\\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{32})\\b");

    /** Highlight span inside the report text for color-coded GUI rendering. */
    public static class HighlightSpan {
        public enum Kind { TECHNIQUE_KEYWORD, EXPLICIT_ID, IOC }

        private final int start;
        private final int end;
        private final Kind kind;
        private final String label;

        public HighlightSpan(int start, int end, Kind kind, String label) {
            this.start = start;
            this.end = end;
            this.kind = kind;
            this.label = label;
        }

        public int getStart() { return start; }
        public int getEnd() { return end; }
        public Kind getKind() { return kind; }
        public String getLabel() { return label; }
    }

    /** Extracted Indicator of Compromise entry. */
    public static class ExtractedIoc {
        private final String type;
        private final String value;

        public ExtractedIoc(String type, String value) {
            this.type = type;
            this.value = value;
        }

        public String getType() { return type; }
        public String getValue() { return value; }
    }

    /** Evaluation metrics against ground-truth technique labels. */
    public static class EvaluationMetrics {
        private final int truePositives;
        private final int falsePositives;
        private final int falseNegatives;
        private final double precision;
        private final double recall;
        private final double f1Score;

        public EvaluationMetrics(int tp, int fp, int fn) {
            this.truePositives = tp;
            this.falsePositives = fp;
            this.falseNegatives = fn;
            this.precision = (tp + fp) == 0 ? 0.0 : (double) tp / (tp + fp);
            this.recall = (tp + fn) == 0 ? 0.0 : (double) tp / (tp + fn);
            this.f1Score = (precision + recall) == 0 ? 0.0
                    : (2.0 * precision * recall) / (precision + recall);
        }

        public int getTruePositives() { return truePositives; }
        public int getFalsePositives() { return falsePositives; }
        public int getFalseNegatives() { return falseNegatives; }
        public double getPrecision() { return precision; }
        public double getRecall() { return recall; }
        public double getF1Score() { return f1Score; }
    }

    /** Full structured result returned after analyzing a threat report. */
    public static class AnalysisResult {
        private final List<ExtractedMatch> matches;
        private final List<ExtractedIoc> iocs;
        private final List<HighlightSpan> highlightSpans;
        private final Map<String, List<ExtractedMatch>> byTactic;
        private final EvaluationMetrics evaluation;

        public AnalysisResult(
                List<ExtractedMatch> matches,
                List<ExtractedIoc> iocs,
                List<HighlightSpan> highlightSpans,
                Map<String, List<ExtractedMatch>> byTactic,
                EvaluationMetrics evaluation) {
            this.matches = matches;
            this.iocs = iocs;
            this.highlightSpans = highlightSpans;
            this.byTactic = byTactic;
            this.evaluation = evaluation;
        }

        public List<ExtractedMatch> getMatches() { return matches; }
        public List<ExtractedIoc> getIocs() { return iocs; }
        public List<HighlightSpan> getHighlightSpans() { return highlightSpans; }
        public Map<String, List<ExtractedMatch>> getByTactic() { return byTactic; }
        public EvaluationMetrics getEvaluation() { return evaluation; }
    }

    private final List<AttackTechnique> knowledgeBase;

    public MitreExtractionEngine(List<AttackTechnique> knowledgeBase) {
        this.knowledgeBase = new ArrayList<>(knowledgeBase);
    }

    /**
     * Analyzes unstructured report text and returns extracted techniques, IOCs,
     * highlight spans, and optional evaluation metrics if expectedIds are provided.
     */
    public AnalysisResult analyze(String reportText, Set<String> expectedIds) {
        if (reportText == null) reportText = "";

        List<String> sentences = splitSentences(reportText);
        Set<String> explicitIdsInText = new LinkedHashSet<>();
        List<HighlightSpan> spans = new ArrayList<>();

        Matcher explicitMatcher = EXPLICIT_TECHNIQUE_PATTERN.matcher(reportText);
        while (explicitMatcher.find()) {
            String tid = explicitMatcher.group(1).toUpperCase(Locale.ROOT);
            explicitIdsInText.add(tid);
            spans.add(new HighlightSpan(
                    explicitMatcher.start(), explicitMatcher.end(),
                    HighlightSpan.Kind.EXPLICIT_ID, tid));
        }

        List<ExtractedMatch> matches = new ArrayList<>();
        for (AttackTechnique technique : knowledgeBase) {
            boolean explicitFound = explicitIdsInText.contains(technique.getId().toUpperCase(Locale.ROOT));
            Set<String> matchedKeywords = new LinkedHashSet<>();
            Set<String> evidenceSentences = new LinkedHashSet<>();
            int totalOccurrences = 0;

            for (String keyword : technique.getKeywords()) {
                Pattern kwPattern = buildBoundaryPattern(keyword);
                Matcher m = kwPattern.matcher(reportText);
                int keywordHits = 0;
                while (m.find()) {
                    keywordHits++;
                    totalOccurrences++;
                    spans.add(new HighlightSpan(
                            m.start(), m.end(),
                            HighlightSpan.Kind.TECHNIQUE_KEYWORD,
                            technique.getId() + " (" + keyword + ")"));
                }
                if (keywordHits > 0) {
                    matchedKeywords.add(keyword);
                    for (String sentence : sentences) {
                        if (kwPattern.matcher(sentence).find()) {
                            evidenceSentences.add(sentence.trim());
                        }
                    }
                }
            }

            if (explicitFound) {
                for (String sentence : sentences) {
                    if (sentence.toUpperCase(Locale.ROOT).contains(technique.getId().toUpperCase(Locale.ROOT))) {
                        evidenceSentences.add(sentence.trim());
                    }
                }
            }

            if (explicitFound || !matchedKeywords.isEmpty()) {
                int confidence = computeConfidence(explicitFound, matchedKeywords.size(),
                        totalOccurrences, evidenceSentences.size());
                matches.add(new ExtractedMatch(
                        technique,
                        confidence,
                        explicitFound,
                        new ArrayList<>(matchedKeywords),
                        new ArrayList<>(evidenceSentences)
                ));
            }
        }

        Collections.sort(matches);

        Map<String, List<ExtractedMatch>> byTactic = new LinkedHashMap<>();
        for (String tactic : TACTIC_ORDER) {
            byTactic.put(tactic, new ArrayList<>());
        }
        for (ExtractedMatch match : matches) {
            byTactic.computeIfAbsent(match.getTechnique().getTactic(), k -> new ArrayList<>()).add(match);
        }

        List<ExtractedIoc> iocs = extractIocs(reportText, spans);
        EvaluationMetrics eval = null;
        if (expectedIds != null && !expectedIds.isEmpty()) {
            eval = evaluate(matches, expectedIds);
        }

        return new AnalysisResult(matches, iocs, spans, byTactic, eval);
    }

    private int computeConfidence(boolean explicitId, int uniqueKeywords, int totalHits, int sentenceCount) {
        if (explicitId) {
            int score = 88 + Math.min(11, uniqueKeywords * 4 + sentenceCount * 2);
            return Math.min(99, score);
        }
        // Heuristic weighted scoring for keyword/phrase evidence
        int score = 48
                + Math.min(28, (uniqueKeywords - 1) * 14)
                + Math.min(12, totalHits * 4)
                + Math.min(9, sentenceCount * 3);
        return Math.max(45, Math.min(97, score));
    }

    private EvaluationMetrics evaluate(List<ExtractedMatch> extracted, Set<String> expectedIds) {
        Set<String> predicted = new LinkedHashSet<>();
        for (ExtractedMatch m : extracted) {
            predicted.add(m.getTechnique().getId().toUpperCase(Locale.ROOT));
        }
        Set<String> truth = new LinkedHashSet<>();
        for (String id : expectedIds) {
            truth.add(id.toUpperCase(Locale.ROOT));
        }

        int tp = 0;
        for (String p : predicted) {
            if (truth.contains(p)) tp++;
        }
        int fp = predicted.size() - tp;
        int fn = truth.size() - tp;
        return new EvaluationMetrics(tp, fp, fn);
    }

    private List<ExtractedIoc> extractIocs(String text, List<HighlightSpan> spans) {
        List<ExtractedIoc> iocs = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();

        collectIocMatches(text, CVE_PATTERN, "CVE Vulnerability", iocs, seen, spans);
        collectIocMatches(text, IPV4_PATTERN, "IPv4 Address", iocs, seen, spans);
        collectIocMatches(text, REGISTRY_PATTERN, "Windows Registry Key", iocs, seen, spans);
        collectIocMatches(text, HASH_PATTERN, "File Hash (MD5/SHA256)", iocs, seen, spans);
        return iocs;
    }

    private void collectIocMatches(
            String text,
            Pattern pattern,
            String label,
            List<ExtractedIoc> out,
            Set<String> seen,
            List<HighlightSpan> spans) {
        Matcher m = pattern.matcher(text);
        while (m.find()) {
            String value = m.group();
            String key = label + "::" + value.toLowerCase(Locale.ROOT);
            if (seen.add(key)) {
                out.add(new ExtractedIoc(label, value));
            }
            spans.add(new HighlightSpan(m.start(), m.end(), HighlightSpan.Kind.IOC, label));
        }
    }

    /**
     * Builds a regex that enforces word/token boundaries where appropriate,
     * while supporting indicators containing punctuation such as ".locked", "admin$", or "-enc".
     */
    private Pattern buildBoundaryPattern(String keyword) {
        String quoted = Pattern.quote(keyword);
        boolean startsWord = !keyword.isEmpty() && Character.isLetterOrDigit(keyword.charAt(0));
        boolean endsWord = !keyword.isEmpty() && Character.isLetterOrDigit(keyword.charAt(keyword.length() - 1));
        String prefix = startsWord ? "(?<![A-Za-z0-9_])" : "";
        String suffix = endsWord ? "(?![A-Za-z0-9_])" : "";
        return Pattern.compile(prefix + quoted + suffix, Pattern.CASE_INSENSITIVE);
    }

    private List<String> splitSentences(String text) {
        List<String> list = new ArrayList<>();
        String[] raw = text.split("(?<=[.!?])\\s+|\\r?\\n+");
        for (String s : raw) {
            if (!s.trim().isEmpty()) {
                list.add(s.trim());
            }
        }
        return list;
    }
}
