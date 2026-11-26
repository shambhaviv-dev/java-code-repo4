import java.util.Collections;
import java.util.List;

/**
 * Represents one MITRE ATT&CK technique extracted from a threat report,
 * along with confidence scoring, matched indicators, and evidence sentences.
 */
public class ExtractedMatch implements Comparable<ExtractedMatch> {

    private final AttackTechnique technique;
    private final int confidencePercent;
    private final boolean explicitIdDetected;
    private final List<String> matchedKeywords;
    private final List<String> evidenceSentences;

    public ExtractedMatch(
            AttackTechnique technique,
            int confidencePercent,
            boolean explicitIdDetected,
            List<String> matchedKeywords,
            List<String> evidenceSentences) {
        this.technique = technique;
        this.confidencePercent = confidencePercent;
        this.explicitIdDetected = explicitIdDetected;
        this.matchedKeywords = Collections.unmodifiableList(matchedKeywords);
        this.evidenceSentences = Collections.unmodifiableList(evidenceSentences);
    }

    public AttackTechnique getTechnique() {
        return technique;
    }

    public int getConfidencePercent() {
        return confidencePercent;
    }

    public boolean isExplicitIdDetected() {
        return explicitIdDetected;
    }

    public List<String> getMatchedKeywords() {
        return matchedKeywords;
    }

    public List<String> getEvidenceSentences() {
        return evidenceSentences;
    }

    @Override
    public int compareTo(ExtractedMatch other) {
        int byConf = Integer.compare(other.confidencePercent, this.confidencePercent);
        if (byConf != 0) return byConf;
        return this.technique.getId().compareTo(other.technique.getId());
    }
}
