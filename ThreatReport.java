import java.util.Collections;
import java.util.Set;

/**
 * Represents a Cyber Threat Intelligence (CTI) report from the sample dataset
 * or imported by the user.
 */
public class ThreatReport {

    private final String reportId;
    private final String title;
    private final String threatActor;
    private final String date;
    private final String source;
    private final String body;
    private final Set<String> expectedTechniqueIds;

    public ThreatReport(
            String reportId,
            String title,
            String threatActor,
            String date,
            String source,
            String body,
            Set<String> expectedTechniqueIds) {
        this.reportId = reportId;
        this.title = title;
        this.threatActor = threatActor;
        this.date = date;
        this.source = source;
        this.body = body;
        this.expectedTechniqueIds = Collections.unmodifiableSet(expectedTechniqueIds);
    }

    public String getReportId() {
        return reportId;
    }

    public String getTitle() {
        return title;
    }

    public String getThreatActor() {
        return threatActor;
    }

    public String getDate() {
        return date;
    }

    public String getSource() {
        return source;
    }

    public String getBody() {
        return body;
    }

    public Set<String> getExpectedTechniqueIds() {
        return expectedTechniqueIds;
    }

    @Override
    public String toString() {
        return reportId + ": " + title;
    }
}
