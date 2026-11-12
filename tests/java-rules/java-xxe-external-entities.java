// Synthetic scanner fixtures only. Never build or execute.
import javax.xml.parsers.DocumentBuilderFactory;
class RuleExample {
    void positive(DocumentBuilderFactory factory) throws Exception {
        // ruleid: java-xxe-external-entities
        factory.setFeature("http://xml.org/sax/features/external-general-entities", true);
    }
    void negative(DocumentBuilderFactory factory) throws Exception {
        // ok: java-xxe-external-entities
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
    }
    void parameterEntities(DocumentBuilderFactory factory) throws Exception {
        // ruleid: java-xxe-external-entities
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", true);
    }
}
