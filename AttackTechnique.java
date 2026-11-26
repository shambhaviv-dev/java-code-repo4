import java.util.Collections;
import java.util.List;

/**
 * Represents a single MITRE ATT&CK Enterprise technique loaded from the knowledge base.
 * Immutable model used across the extraction engine, dataset viewer, and GUI.
 */
public class AttackTechnique {

    public enum Severity {
        CRITICAL, HIGH, MEDIUM, LOW;

        public static Severity fromString(String value) {
            if (value == null) return MEDIUM;
            switch (value.trim().toUpperCase()) {
                case "CRITICAL": return CRITICAL;
                case "HIGH":     return HIGH;
                case "LOW":      return LOW;
                default:         return MEDIUM;
            }
        }
    }

    private final String id;
    private final String tactic;
    private final String name;
    private final Severity severity;
    private final List<String> keywords;
    private final String mitigation;
    private final String description;

    public AttackTechnique(
            String id,
            String tactic,
            String name,
            Severity severity,
            List<String> keywords,
            String mitigation,
            String description) {
        this.id = id;
        this.tactic = tactic;
        this.name = name;
        this.severity = severity;
        this.keywords = Collections.unmodifiableList(keywords);
        this.mitigation = mitigation;
        this.description = description;
    }

    public String getId() {
        return id;
    }

    public String getTactic() {
        return tactic;
    }

    public String getName() {
        return name;
    }

    public Severity getSeverity() {
        return severity;
    }

    public List<String> getKeywords() {
        return keywords;
    }

    public String getMitigation() {
        return mitigation;
    }

    public String getDescription() {
        return description;
    }

    @Override
    public String toString() {
        return id + " - " + name + " (" + tactic + ")";
    }
}
