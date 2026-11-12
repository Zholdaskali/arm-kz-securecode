// Synthetic scanner fixtures only. Never build or execute.
import javax.xml.parsers.DocumentBuilderFactory;
class RuleExample {
    void positive(DocumentBuilderFactory factory) throws Exception {
        // ruleid: java-xxe-doctype-enabled
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
    }
    void negative(DocumentBuilderFactory factory) throws Exception {
        // ok: java-xxe-doctype-enabled
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    }
}
